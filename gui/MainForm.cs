using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using System.Numerics;

namespace NavicatKeygenGUI;

/// Navicat 17 离线激活工具（针对 17.3.12 验证通过）
/// 1. Patch libcc.dll 一字节（Qa.. -> Ta..）替换激活公钥
/// 2. DES 生成序列号
/// 3. 用内置私钥（BT=01 签名语义填充）生成离线激活码
public sealed class MainForm : Form
{
    // ---------- 内置 2048bit RSA 私钥（与 libcc patch 后的公钥配对） ----------
    private const string PrivateKeyPem = """
-----BEGIN PRIVATE KEY-----
MIIEOwIBADANBgkqhkiG9w0BAQEFAASCBCUwggQhAgEAAoIBAQDDV2oXdKQJoACY
zOzzz0ip1b0zZ0h2HeMb3I9yYueYmIakEXgT1UdIwZ7yg8DLaQkOZ023gFwTKC+y
wR+CKe9rm3mObfnZQCgOixQmRNcZCGkBYwXh8GYGk7cR50bras6yowGCZJ0DLEJI
8FEkg4VHRCBkVtGdTR+uPfh+JWaBiIu5lICYhuzxnGIc92nWgPi1Sm+wVyLhAm1g
2M2cZTZY8fqu8KEaXUhEqvEy2ouJ6Wy9qNSPKuA4Lo2bKZgy9k0RHeG0US0vV5Bs
LJN8Oa1jJDVa3g63XaXF/TBUhHmZwY3tcJclEc4UdJ/WDNdZptFK+a3WeuXuxbpy
PGWO65NrAgMBAAECggEAGUMDa950AGawp4nEgOrW1zEvfLo9qNW/YWBGEHyvrFLH
JZNAmj8ob842AY0kVg09iBt0kAO0JPe++k07B3NhrjIt6XOvvdVAoNFi2YImpinQ
vc49cDTH8uT4IFw2QnfrV1gpsQlaTPupnLjjw/dxK8mEEP8i4BdVm3CtzMj0/LvI
K4z+Nzgu5WRpuc9JIaIOY6OtJAoePVr0+80uBoZ1v/S9uZucWSkwYbM+iSz71C8x
5swsAjCw3R/1DCFvTOdCL0qHbB3txjkj95PqPdRv4S4Xdo37MK0M+YKBHyaPnGnJ
ffJuH8NRsaw6wzCvDlI5bLrNytxbt0erw6EQPq6L4QICAf0Cgf9iPxOpOCY+LUQy
soI9Q4mjX+5/ctBzvIxgfwZClVPJ+zwsSyzNHlEeDeRPuXaXl+hjyVTbCLsiR4Me
DaQ3aBPTiw1bP9y3s6F5e8O4t37KtELlCRCJxt1PQLyj6YG4SdYaeTaTDuTY22pD
3fWChYr0EChu0aNDi+GpnWhbnB1s56FOwGDdj84uE04DgPZcy63fdGZx1lLs5I2E
s3P8LN56MEXAGHU9CjNvfLOm56E2xuCv3DSWdyLQT75rNZyEQYjVz6hWqpZ5Ydr+
lCf6E/Sggt776OSyuutD5G7QevU8u+DH5CHFMLASVdCj/GZGPMPLLZtUO8yqYnDi
cd2T04cCAgExAoH/UP9t5zJKnTJWqnFvXLDktdPuXha7ct+84AV5lMVmCfzeVCo6
KnXXLK8JTw05j6uGxVYEZnyhQ5avq8RVYfSle9+FSHizMKSg+PYnm490sgvBpvA9
OUnBxYg6vexSrSv6n2LVspIx6/OhfYht04jj0WnM2+hr8NFPX7ZNhlGEFPg2jiWe
9quLsYLq64qUElc95x8hIrMvNO0NG52TfxFC7nwD1WaUqZlSZJTrzCvlRrLaJUKn
/HEGO7Wy6NKPUp5xAM2uHJ2RZ0tc8EwXVV7EbNzYl9kfS5c9RYD8N1dX/hVrMYGM
sfT9BHDJjZkWfMu2JDlaeSzABK0aIib8JdbbAgIAyw==
-----END PRIVATE KEY-----
""";

    private static readonly byte[] LibccDesKey = { 0xE9, 0x7F, 0xB0, 0x60, 0x77, 0x45, 0x90, 0xAE };
    private static readonly byte[] PatchAnchor1 = { 0x4D, 0x49, 0x00, 0x00, 0x49, 0x42, 0x00, 0x00 }; // MI..IB..
    private static readonly byte[] PatchAnchor2 = { 0x51, 0x61, 0x00, 0x00 }; // Qa..  -> 51:='Q'

    // 控件
    private TextBox txtPath = null!;
    private Button btnBrowse = null!, btnPatch = null!;
    private CheckBox chkHosts = null!, chkReg = null!;
    private TextBox txtKeygen = null!;
    private Button btnGenerate = null!, btnCopyKeygen = null!;
    private TextBox txtUser = null!, txtOrg = null!, txtRequest = null!, txtActivation = null!;
    private Button btnActivate = null!;
    private StatusStrip _status = null!;
    private ToolStripStatusLabel _lblStatus = null!;

    public MainForm()
    {
        Text = "Navicat 17 Keygen & Patcher (17.3.12)";
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Consolas", 9.5f);
        BuildUi();
        TryAutodetectPath();
        SetStatus($"就绪. 私钥模数 {N.GetByteCount()*8}bit, e={E}");
    }

    private static Button MkBtn(string text)
    {
        var bt = new Button { Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(14, 4, 14, 4) };
        return bt;
    }

    // ===== v7: 运行时按真实字体测量排版 =====
    private GroupBox _g1 = null!, _g2 = null!, _g3 = null!;
    private Label _lblSub = null!;
    private static int M(Control l) => TextRenderer.MeasureText(l.Text, l.Font).Width + 8;   // 标签实际宽
    private static int MH(Control l) => TextRenderer.MeasureText(l.Text, l.Font).Height + 6;
    private static int MBW(Button b) => b.PreferredSize.Width;

    private void BuildUi()
    {
        ClientSize = new Size(964, 830);

        _g1 = new GroupBox { Text = "1. Patcher", Location = new Point(12, 8), Size = new Size(940, 140), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
        txtPath = new TextBox { Height = 30, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
        btnBrowse = MkBtn(".."); btnPatch = MkBtn("Patch!");
        chkHosts = new CheckBox { Text = "HOSTS  (127.0.0.1 activate.navicat.com)", AutoSize = true, Checked = true };
        chkReg = new CheckBox { Text = "清理注册信息 (Clear Registration)", AutoSize = true, Checked = true };
        chkReg.AccessibleDescription = "删除 HKCU\\Software\\PremiumSoft\\NavicatPremium\\Registration17X* 注册信息；删除前自动 reg export 备份到 NavicatKeygenBackup。";
        btnBrowse.Click += (_, _) => { using var dlg = new FolderBrowserDialog(); if (dlg.ShowDialog(this) == DialogResult.OK) txtPath.Text = dlg.SelectedPath; };
        btnPatch.Click += (_, _) => DoPatch();
        _g1.Controls.Add(new Label { Name = "lblPath", Text = "Applied Path:", AutoSize = true });
        _g1.Controls.AddRange(new Control[] { txtPath, btnBrowse, btnPatch, chkHosts, chkReg });

        _g2 = new GroupBox { Text = "2. KeyGen", Location = new Point(12, 160), Size = new Size(940, 150), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
        _lblSub = new Label { Text = "Navicat Premium 17   \u00b7   Simplified Chinese   \u00b7   17.3.12", AutoSize = true, ForeColor = Color.SeaGreen };
        txtKeygen = new TextBox { Height = 40, ReadOnly = true, Font = new Font("Consolas", 15f, FontStyle.Bold), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
        btnGenerate = MkBtn("Generate!"); btnCopyKeygen = MkBtn("Copy");
        btnGenerate.Click += (_, _) => txtKeygen.Text = GenerateKey();
        btnCopyKeygen.Click += (_, _) => { if (txtKeygen.Text.Length > 0) Clipboard.SetText(txtKeygen.Text); };
        _g2.Controls.Add(new Label { Name = "lblKey", Text = "Keygen:", AutoSize = true });
        _g2.Controls.AddRange(new Control[] { _lblSub, txtKeygen, btnGenerate, btnCopyKeygen });

        _g3 = new GroupBox { Text = "3. Offline Activation", Location = new Point(12, 322), Size = new Size(940, 460), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
        txtUser = new TextBox { Height = 30, Text = "culla", Anchor = AnchorStyles.Top | AnchorStyles.Left };
        txtOrg = new TextBox { Height = 30, Text = "Navicat", Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
        txtRequest = new TextBox { Multiline = true, ScrollBars = ScrollBars.Vertical, WordWrap = true, Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
        txtActivation = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true, Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
        btnActivate = MkBtn("Generate Activation Code!");
        btnActivate.Anchor = AnchorStyles.Bottom;
        btnActivate.Click += (_, _) => DoActivation();
        _g3.Controls.Add(new Label { Name = "lblUser", Text = "UserName:", AutoSize = true });
        _g3.Controls.Add(new Label { Name = "lblOrg", Text = "Organization:", AutoSize = true });
        _g3.Controls.Add(new Label { Name = "lblReq", Text = "Request Code:", AutoSize = true });
        _g3.Controls.Add(new Label { Name = "lblAct", Text = "Activation Code:", AutoSize = true });
        _g3.Controls.AddRange(new Control[] { txtUser, txtOrg, txtRequest, txtActivation, btnActivate });

        Controls.Add(_g1); Controls.Add(_g2); Controls.Add(_g3);
        _status = new StatusStrip();
        _lblStatus = new ToolStripStatusLabel { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
        _status.Items.Add(_lblStatus);
        Controls.Add(_status);
    }

    private bool _ready = false;
    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        Relayout(); _ready = true;
    }
    // 窗口尺寸/DPI/字体变化 -> 全部重排（控件位置随实际宽度重算，避免遮挡）
    protected override void OnClientSizeChanged(EventArgs e) { base.OnClientSizeChanged(e); if (_ready) Relayout(); }
    protected override void OnFontChanged(EventArgs e) { base.OnFontChanged(e); if (_ready) Relayout(); }
    private void Relayout() { try { Layout1(); Layout2(); Layout3(); } catch { } }

    private void Layout1()
    {
        var lbl = (Label)_g1.Controls["lblPath"]!;
        int rowY = 34, gap = 10;
        lbl.Location = new Point(16, rowY + (txtPath.Height - MH(lbl)) / 2 + 2);
        btnPatch.Width = MBW(btnPatch); btnPatch.Height = 36;
        btnBrowse.Width = MBW(btnBrowse); btnBrowse.Height = 36;
        btnPatch.Location = new Point(_g1.Width - 16 - btnPatch.Width, rowY - 3);
        btnBrowse.Location = new Point(btnPatch.Left - 10 - btnBrowse.Width, rowY - 3);
        txtPath.SetBounds(16 + M(lbl) + gap, rowY, btnBrowse.Left - gap - (16 + M(lbl) + gap) - 8, 32);
        chkHosts.Location = new Point(16 + M(lbl) + gap, rowY + 52);
        chkReg.Location = new Point(16 + M(lbl) + gap, chkHosts.Bottom + 6);
        _g1.Height = chkReg.Bottom + 16;
    }
    private void Layout2()
    {
        var lbl = (Label)_g2.Controls["lblKey"]!;
        _lblSub.Location = new Point(16, 26);
        int rowY = _lblSub.Bottom + 14;
        btnCopyKeygen.Width = MBW(btnCopyKeygen); btnCopyKeygen.Height = 40;
        btnGenerate.Width = MBW(btnGenerate); btnGenerate.Height = 40;
        btnCopyKeygen.Location = new Point(_g2.Width - 16 - btnCopyKeygen.Width, rowY - 3);
        btnGenerate.Location = new Point(btnCopyKeygen.Left - 10 - btnGenerate.Width, rowY - 3);
        lbl.Location = new Point(16, rowY + (txtKeygen.Height - MH(lbl)) / 2 + 2);
        txtKeygen.SetBounds(16 + M(lbl) + 10, rowY, btnGenerate.Left - (16 + M(lbl) + 10) - 12, 40);
        _g2.Height = Math.Max(txtKeygen.Bottom, btnCopyKeygen.Bottom) + 18;
        _g2.Top = _g1.Bottom + 14;
    }
    private void Layout3()
    {
        var lu = (Label)_g3.Controls["lblUser"]!; var lo = (Label)_g3.Controls["lblOrg"]!;
        var lr = (Label)_g3.Controls["lblReq"]!; var la = (Label)_g3.Controls["lblAct"]!;
        int y1 = 36;
        lu.Location = new Point(16, y1 + 5);
        txtUser.SetBounds(16 + M(lu) + 8, y1, 300, 30);
        lo.Location = new Point(txtUser.Right + 40, y1 + 5);
        txtOrg.SetBounds(lo.Right + 8, y1, _g3.Width - (lo.Right + 8) - 16, 30);
        int y2 = Math.Max(txtUser.Bottom, txtOrg.Bottom) + 22;
        lr.Location = new Point(16, y2);
        la.Location = new Point(_g3.Width / 2 + 8, y2);
        int top = y2 + MH(lr) + 6;
        btnActivate.Width = MBW(btnActivate); btnActivate.Height = 42;
        int boxBottom = _g3.Height - btnActivate.Height - 34;
        txtRequest.SetBounds(16, top, _g3.Width / 2 - 24, boxBottom - top);
        txtActivation.SetBounds(_g3.Width / 2 + 8, top, _g3.Width / 2 - 24, boxBottom - top);
        btnActivate.Location = new Point((_g3.Width - btnActivate.Width) / 2, _g3.Height - btnActivate.Height - 16);
        _g3.Top = _g2.Bottom + 14;
        _g3.Height = ClientSize.Height - _g3.Top - _status.Height - 8;
    }

    private void SetStatus(string s) { _lblStatus.Text = s; }

    // ================= Patcher =================
    private void TryAutodetectPath()
    {
        string[] cands =
        {
            @"D:\Program Files\PremiumSoft\Navicat Premium 17",
            @"C:\Program Files\PremiumSoft\Navicat Premium 17",
            @"C:\Program Files (x86)\PremiumSoft\Navicat Premium 17",
        };
        foreach (var c in cands) if (File.Exists(Path.Combine(c, "libcc.dll"))) { txtPath.Text = c; return; }
    }

    private static int FindBytes(byte[] data, byte[] pat, int start = 0)
    {
        for (int i = start; i <= data.Length - pat.Length; i++)
        {
            bool ok = true;
            for (int k = 0; k < pat.Length; k++) if (data[i + k] != pat[k]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }

    // 备份目录: <安装目录>\NavicatKeygenBackup\
    //   libcc.dll.original  首次 Patch 前保存的官方原件
    //   libcc.dll.cracked   已破解副本（下次 Patch 优先直接复制）
    private void DoPatch()
    {
        try
        {
            string dir = txtPath.Text.Trim();
            string libcc = Path.Combine(dir, "libcc.dll");
            if (!File.Exists(libcc)) { MessageBox.Show(this, "找不到 libcc.dll: " + libcc); return; }
            if (IsNavicatRunning()) { MessageBox.Show(this, "请先关闭 Navicat 再打补丁。", "Navicat 正在运行"); return; }

            if (chkReg.Checked) ClearRegistration(dir);

            string bakDir = Path.Combine(dir, "NavicatKeygenBackup");
            string bakOrig = Path.Combine(bakDir, "libcc.dll.original");
            string bakCrack = Path.Combine(bakDir, "libcc.dll.cracked");
            Directory.CreateDirectory(bakDir);

            // 状态判定: official=未破解官方 / cracked=已破解 / unknown=其他
            static string Classify(byte[] d)
            {
                int a1 = FindBytes(d, PatchAnchor1);
                if (a1 < 0) return "unknown";
                int a2 = FindBytes(d, PatchAnchor2, a1);
                return (a2 >= 0 && a2 - a1 <= 0x100) ? "official" : "cracked";
            }
            void AtomicReplace(string src, string dst)
            {
                string tmp = dst + ".tmp";
                File.Copy(src, tmp, true);
                File.Delete(dst);
                File.Move(tmp, dst);
            }

            // ===== 第 1 步：确保有官方原件备份 =====
            byte[] cur = File.ReadAllBytes(libcc);
            string curState = Classify(cur);
            bool hasOrig = File.Exists(bakOrig);
            if (!hasOrig)
            {
                if (curState == "official")
                {
                    File.Copy(libcc, bakOrig, true);
                    SetStatus("已备份官方原件: " + bakOrig);
                    hasOrig = true;
                }
                else
                {
                    MessageBox.Show(this,
                        "当前 libcc.dll 不是未破解的官方版（" + (curState == "cracked" ? "已破解" : "状态未知") + "），" +
                        "且备份里没有官方原件 (libcc.dll.original)。\n\n" +
                        "为避免把非官方文件当原件，请先用官方安装包覆盖安装一次，再点 Patch!。",
                        "缺少官方原件备份", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            // ===== 第 2 步：从官方原件还原 libcc.dll =====
            if (Classify(File.ReadAllBytes(bakOrig)) != "official")
            {
                MessageBox.Show(this, "备份的 libcc.dll.original 校验异常（不是未破解官方版），已中止。\n备份文件: " + bakOrig,
                    "备份损坏", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            AtomicReplace(bakOrig, libcc);
            SetStatus("已从官方原件还原 libcc.dll");

            // ===== 第 3 步：破解 = 定位公钥锚点，打一字节 (Q->T) =====
            byte[] data = File.ReadAllBytes(libcc);   // 此时 = 官方原件
            int a1 = FindBytes(data, PatchAnchor1);
            int a2 = (a1 >= 0) ? FindBytes(data, PatchAnchor2, a1) : -1;
            if (a1 < 0 || a2 < 0 || a2 - a1 > 0x100)
            {
                // 锚点异常才回退：用归档的 cracked 副本（若存在且校验通过）
                if (File.Exists(bakCrack) && Classify(File.ReadAllBytes(bakCrack)) == "cracked")
                {
                    AtomicReplace(bakCrack, libcc);
                    if (chkHosts.Checked) PatchHosts();
                    MessageBox.Show(this,
                        "已还原官方原件；但当前版本公钥锚点异常，改用归档破解副本:\n" + bakCrack,
                        "回退副本", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                MessageBox.Show(this, "官方原件里找不到补丁锚点，且无可用破解副本（版本可能不受支持）。");
                return;
            }
            data[a2] = 0x54; // Q -> T
            File.WriteAllBytes(libcc + ".tmp", data);
            File.Delete(libcc); File.Move(libcc + ".tmp", libcc);
            // 一致性校验：patch 结果应与归档副本一致（若存在）
            string note = "";
            if (File.Exists(bakCrack))
            {
                if (Sha256Of(libcc) != Sha256Of(bakCrack))
                    note = "\n\n注意: 本次 patch 产物与旧归档 cracked 不一致(公钥不同?)，已更新归档。";
            }
            File.Copy(libcc, bakCrack, true);         // 归档/更新破解副本
            if (chkHosts.Checked) PatchHosts();
            SetStatus($"已还原并 patch：锚点 0x{a1:x}，补丁 @0x{a2:x} (51->54)");
            txtKeygen.Text = GenerateKey();   // patch 完成即出序列号
            MessageBox.Show(this,
                "完成：\n\n1) 从官方原件还原 libcc.dll\n2) 定位公钥锚点 MI..IB.. @0x" + a1.ToString("x") +
                "\n   打一字节补丁 @0x" + a2.ToString("x") + " (51->54, Q->T)\n3) 破解副本已归档: " + bakCrack + "\n" +
                (chkHosts.Checked ? "4) hosts: activate.navicat.com -> 127.0.0.1\n" : "") + note,
                "补丁完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Patch 失败(可能需要管理员权限):\n" + ex.Message, "错误");
        }
    }

    private static string Sha256Of(string file)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        using var fs = File.OpenRead(file);
        return Convert.ToHexString(sha.ComputeHash(fs));
    }

    // 删除 Navicat 17 注册信息键（HKCU，无需管理员）。删除前 reg export 备份，双击 .reg 可恢复。
    private void ClearRegistration(string installDir)
    {
        try
        {
            using var root = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\PremiumSoft\NavicatPremium", writable: true);
            if (root == null) { SetStatus("注册表无 NavicatPremium 键，跳过清理"); return; }
            string[] subs = root.GetSubKeyNames().Where(n => n.StartsWith("Registration")).ToArray();
            if (subs.Length == 0) { SetStatus("无注册信息键，无需清理"); return; }
            string bakDir = Path.Combine(installDir, "NavicatKeygenBackup");
            Directory.CreateDirectory(bakDir);
            foreach (var name in subs)
            {
                string keyPath = @"HKCU\Software\PremiumSoft\NavicatPremium\" + name;
                string regFile = Path.Combine(bakDir, name + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".reg");
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo("reg.exe", "export \"" + keyPath + "\" \"" + regFile + "\" /y")
                    { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
                    System.Diagnostics.Process.Start(psi)?.WaitForExit(5000);
                } catch { }
                root.DeleteSubKeyTree(name, throwOnMissingSubKey: false);
                SetStatus("已清理注册信息: " + name + "（备份 " + Path.GetFileName(regFile) + "）");
            }
        }
        catch (Exception ex) { SetStatus("清理注册表失败: " + ex.Message); }
    }

    private static bool IsNavicatRunning() =>
        System.Diagnostics.Process.GetProcessesByName("navicat").Length > 0;

    private static void PatchHosts()
    {
        string hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        var lines = new List<string>(File.ReadAllLines(hosts));
        if (lines.Any(l => l.Contains("activate.navicat.com"))) return;
        lines.Add("");
        lines.Add("# navicat");
        lines.Add("127.0.0.1 activate.navicat.com");
        File.WriteAllLines(hosts, lines);
    }

    // ================= KeyGen =================
    // DES 加密字节[2..]，头部 'h*'，按语言/产品编码。Base32(RFC4648) 分组 'XXXX-XXXX-XXXX-XXXX'
    // 锁定本版本: Premium + Simplified Chinese (0xCE 0x32), 产品字节 0x65, 版本字节 0x10
    private static string GenerateKey()
    {
        var rnd = Random.Shared;
        var b = new byte[8];
        b[0] = (byte)rnd.Next(256); b[1] = (byte)rnd.Next(256); b[2] = (byte)rnd.Next(256);
        b[3] = 0xCE;   // cn
        b[4] = 0x32;   // cn
        b[5] = 0x65;   // Premium
        b[6] = 0x10; b[7] = 0xFF;

        byte[] enc;
        using (var des = DES.Create())
        {
            des.Key = LibccDesKey; des.Mode = CipherMode.ECB; des.Padding = PaddingMode.PKCS7;
            enc = des.CreateEncryptor().TransformFinalBlock(b, 0, b.Length);
        }
        var ten = new byte[10];
        ten[0] = 0x68; ten[1] = 0x2A;
        Array.Copy(enc, 0, ten, 2, 8);
        string b32 = Base32Encode(ten); // 16 chars
        return string.Join("-", b32.Chunk(4).Select(c => new string(c)));
    }

    private const string B32A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static string Base32Encode(byte[] data)
    {
        var sb = new StringBuilder();
        int bits = 0, val = 0;
        foreach (byte t in data)
        {
            val = (val << 8) | t; bits += 8;
            while (bits >= 5) { sb.Append(B32A[(val >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(B32A[(val << (5 - bits)) & 31]);
        return sb.ToString().TrimEnd('=');
    }

    // ================= Activation =================
    // 直接内联 n/e/d（该私钥为多素数 CRT 格式，.NET ImportFromPem 不认，BigInteger 无碍）
    private static readonly BigInteger N = BigInteger.Parse("0c3576a1774a409a00098ccecf3cf48a9d5bd336748761de31bdc8f7262e7989886a4117813d54748c19ef283c0cb69090e674db7805c13282fb2c11f8229ef6b9b798e6df9d940280e8b142644d7190869016305e1f0660693b711e746eb6aceb2a30182649d032c4248f0512483854744206456d19d4d1fae3df87e256681888bb994809886ecf19c621cf769d680f8b54a6fb05722e1026d60d8cd9c653658f1faaef0a11a5d4844aaf132da8b89e96cbda8d48f2ae0382e8d9b299832f64d111de1b4512d2f57906c2c937c39ad6324355ade0eb75da5c5fd3054847999c18ded70972511ce14749fd60cd759a6d14af9add67ae5eec5ba723c658eeb936b", System.Globalization.NumberStyles.HexNumber);
    private static readonly BigInteger E = BigInteger.Parse("0010001", System.Globalization.NumberStyles.HexNumber);
    private static readonly BigInteger D = BigInteger.Parse("01943036bde740066b0a789c480ead6d7312f7cba3da8d5bf616046107cafac52c72593409a3f286fce36018d24560d3d881b749003b424f7befa4d3b077361ae322de973afbdd540a0d162d98226a629d0bdce3d7034c7f2e4f8205c364277eb575829b1095a4cfba99cb8e3c3f7712bc98410ff22e017559b70adccc8f4fcbbc82b8cfe37382ee56469b9cf4921a20e63a3ad240a1e3d5af4fbcd2e068675bff4bdb99b9c59293061b33e892cfbd42f31e6cc2c0230b0dd1ff50c216f4ce7422f4a876c1dedc63923f793ea3dd46fe12e17768dfb30ad0cf982811f268f9c69c97df26e1fc351b1ac3ac330af0e52396cbacdcadc5bb747abc3a1103eae8be1", System.Globalization.NumberStyles.HexNumber);
    private static readonly int NBYTES = 256;

    private static BigInteger ToUnsignedBE(byte[] b)
    {
        var be = b.Reverse().ToList(); be.Add((byte)0);
        return new BigInteger(be.ToArray());
    }

    private static byte[] ToBE(BigInteger v, int len)
    {
        var le = v.ToByteArray();               // 小端, 可能带符号字节
        var be = new byte[len];
        for (int i = 0; i < le.Length && i < len; i++)
            be[len - 1 - i] = le[i];
        return be;
    }

    private void DoActivation()
    {
        try
        {
            string reqB64 = txtRequest.Text.Trim();
            if (reqB64.Length == 0) { MessageBox.Show(this, "请粘贴请求码 (Request Code)。"); return; }
            byte[] cipher;
            try { cipher = Convert.FromBase64String(reqB64); }
            catch { MessageBox.Show(this, "请求码不是合法 Base64。"); return; }

            // 请求码: 客户端用"公钥加密"(其实是 BT01 加密语义), 我们用 d 还原
            string plain = DecodePkcs1(Pow(cipher, D));

            // 解析 {"K":"..","DI":"..","P":".."}
            string K = Extract(plain, "\"K\":\"");
            string DI = Extract(plain, "\"DI\":\"");
            if (K.Length == 0 || DI.Length == 0)
            {
                MessageBox.Show(this, "请求码解密失败(公钥不匹配?)。解密结果:\n" + plain,
                    "解密失败"); return;
            }
            string user = string.IsNullOrWhiteSpace(txtUser.Text) ? "User" : txtUser.Text.Trim();
            string org = string.IsNullOrWhiteSpace(txtOrg.Text) ? "Org" : txtOrg.Text.Trim();
            string resp = $"{{\"K\":\"{K}\", \"DI\":\"{DI}\", \"N\":\"{user}\", \"O\":\"{org}\", \"T\":2298472123}}";

            byte[] outb = Pow(EncodePkcs1(Encoding.UTF8.GetBytes(resp), 0x01), D); // 签名语义
            txtActivation.Text = Convert.ToBase64String(outb);
            SetStatus($"请求明文: {plain}");
            MessageBox.Show(this, "激活码已生成，粘贴回 Navicat 即可完成离线激活。\n\n" +
                "如果激活失败(90030001)：确认已断网/hosts 生效，且使用本工具 patch 过的 libcc.dll。",
                "完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "生成激活码失败:\n" + ex.Message, "错误");
        }
    }

    private static byte[] Pow(byte[] baseBE, BigInteger exp)
    {
        var v = BigInteger.ModPow(ToUnsignedBE(baseBE), exp, N);
        return ToBE(v, NBYTES);
    }
    private static byte[] EncodePkcs1(byte[] msg, byte blockType)
    {
        int ps = NBYTES - 3 - msg.Length;
        if (ps < 8) throw new Exception("明文过长");
        var em = new byte[NBYTES];
        em[0] = 0; em[1] = blockType;
        for (int i = 0; i < ps; i++) em[2 + i] = blockType == 1 ? (byte)0xFF : (byte)0xAB;
        Array.Copy(msg, 0, em, 2 + ps + 1, msg.Length);
        return em;
    }
    private static string DecodePkcs1(byte[] em)
    {
        // 去填充: 00 01 FF..00 或 00 02 rand..00
        int idx = 2;
        while (idx < em.Length && em[idx] != 0) idx++;
        if (idx >= em.Length) return "";
        return Encoding.UTF8.GetString(em, idx + 1, em.Length - idx - 1).TrimEnd('\0');
    }

    private static string Extract(string s, string key)
    {
        int i = s.IndexOf(key, StringComparison.Ordinal);
        if (i < 0) return "";
        i += key.Length;
        int j = s.IndexOf('"', i);
        return j < 0 ? "" : s.Substring(i, j - i);
    }
}

public static class Program
{
    [STAThread]
    public static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try { Application.SetHighDpiMode(HighDpiMode.SystemAware); } catch { }
        Application.Run(new MainForm());
    }
}
