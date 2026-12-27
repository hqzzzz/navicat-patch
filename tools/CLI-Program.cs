using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;

namespace NavicatKeygen;

/* ---------------------------------------------------------------------------------------------
 *  Navicat 17 / 18 离线激活助手（控制台）
 *
 *  算法来自吾爱破解两篇帖子，并在本机 Navicat Premium 17.3.x 上逐项实测确认：
 *    引用1 《XX XX v12.0.23.0 破解教程》        —— 序列号 = 10 字节负载，DES/ECB + Base32
 *    引用5 《Navicat被大家玩死了》(tid=2067565)  —— DES 密钥在 libcc.dll，可用特征码自动定位
 *
 *  本机实测（libcc.dll 131863112 字节，SHA256 35957d597915eca7...3394986）：
 *    特征码 80 78 01 2A (cmp byte ptr [rax+1],2A) 命中 3 处，
 *    每处附近 4C 8D 0D <rel32> (lea r9,[rip+disp]) 指向 .data 里的 8 字节 DES 密钥：
 *      #1 -> 64ADF32FAEF21A27   Navicat 12 时代遗留常量
 *      #2 -> E97FB060774590AE   17.3.x 实际使用
 *      #3 -> E97FB060774590AE   同上，第二处引用
 *    归属已用真实序列号反证：NAVG-BCJQ-3UYB-DLMU 用 E97F... 解出
 *      D03749 CE32 65 10 FF（CE32=简中, 65=Premium企业, FF=站点许可），结构吻合；
 *      用 64AD... 解出乱码。
 *
 *  内置 RSA-2048 公钥以 PEM 文本存于 navicat.exe 偏移 0x3c225b4（.rsrc 节）。
 *  本程序不注入代码、不换 dll：只做「算序列号 + 原地换公钥 + 用私钥签发激活码」。
 *  ------------------------------------------------------------------------------------------- */

internal static class Program
{
    private const string DefaultInstallDir = @"D:\Program Files\PremiumSoft\Navicat Premium 17";

    private static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { /* 输出被重定向时可能失败 */ }

        var cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "";
        var rest = args.Skip(1).ToArray();

        try
        {
            return cmd switch
            {
                "selftest" => Commands.SelfTest(),
                "analyze"  => Commands.Analyze(rest),
                "patchscan"=> Commands.PatchScan(rest),
                "serial"   => Commands.Serial(rest),
                "keypair"  => Commands.KeyPair(rest),
                "decrypt"  => Commands.DecryptRequest(rest),
                "activate" => Commands.Activate(rest),
                "patch"    => Commands.PatchPubKey(rest),
                "patch1"   => Commands.PatchOneByte(rest),
                "patchnew" => Commands.PatchNewKey(rest),
                "restore"  => Commands.Restore(rest),
                ""         => Usage(2),
                "--help" or "-h" or "help" => Usage(0),
                _ => Errors.Fail($"未知子命令: {cmd}（用 --help 看用法）"),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine($"[错误] {ex.Message}");
            if (Environment.GetEnvironmentVariable("NK_DEBUG") == "1")
                Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static int Usage(int code)
    {
        Console.WriteLine($"""
            Navicat 17/18 离线激活助手   （纯托管 DES + RSA，无第三方依赖）

            用法: navicat-keygen <子命令> [参数]

              selftest
                    用本机实测得到的向量自检 DES / Base32 / 序列号实现

              analyze [安装目录]
                    只读。用特征码在 libcc.dll 里定位并提取 DES 密钥；
                    从 navicat.exe 提取内置 RSA 公钥。默认目录:
                      {DefaultInstallDir}

              serial [选项]
                    算注册序列号（16 字符，NAV 开头）。选项:
                      --key <16位16进制>     DES 密钥（默认 E97FB060774590AE，17.3.x 实测值）
                      --lang zh|en|zh_tw     语言 -> 第 6/7 字节 (CE32 / AC88 / AA99)
                      --b3 <hex> --b4 <hex> --b5 <hex>   三个自由字节
                      --b9 <hex>             第 9 字节：高 4 位 = 主版本号
                      --b10 fb|fc|fd|fe|ff   第 10 字节：期限权利类型
                      --from <序列号>        反解一个已知可用序列号，照抄它的字节结构
                      --random               把三个自由字节随机化 —— 得到号码全新、
                                             结构与已验证样本一致的序列号

              keypair [--out <目录>]
                    生成 RSA-2048 密钥对（PKCS#8 私钥 private.pem / 公钥 public.pem）

              decrypt <请求码文件|-> --private <private.pem>
                    用你的私钥解开 Navicat 的离线激活请求码，打印 JSON

              activate <请求码文件|-> --private <private.pem> [--name N] [--org O] [--time]
                    按请求码里的 K / DI 组装激活码明文并用私钥签名，输出可直接粘贴的激活码

              patchscan [安装目录] [--show N]
                    只读。不换整块公钥，而是在官方模数 N 上找「改一个十六进制位
                    就让 N 出现小素因子」的方案（nszy007/rpatch 思路）。
                    长度不变，因此可原地改写，不动 .rsrc 资源长度。

              patch1 [安装目录] [--yes] [--out <目录>] [--nth N]
                    一字节 patch：直接把 navicat.exe 内置公钥的 N 改一个字符，
                    并在 --out（默认当前目录）写出配对的 private.pem / public.pem。
                    这是推荐的 patch 方式，比 patch --public 安全得多。

              patchnew [安装目录] [--out <目录>] [--yes]
                    生成一把【全新的 RSA-2048】密钥并装进 navicat.exe。
                    官方公钥与任意 RSA-2048 公钥的 base64 都是 392 字符（2048 位模数
                    的 DER 长度是确定的 294 字节），因此以官方 PEM 为模板只替换 base64
                    正文即可逐字节等长落盘，不动 .rsrc。这是"用新密钥"的推荐方式。

              patch [安装目录] --public <public.pem> [--yes]
                    把 navicat.exe 内置公钥原地替换为你自己的公钥。
                    先备份为 navicat.exe.bak-<时间戳>；改动会使 Authenticode 签名失效。

              restore [安装目录] [--yes]
                    用最近一次备份还原 navicat.exe

            离线激活完整流程（务必全程断网：Navicat 会用 UDP/123 校时并经 443 上报）
              1) analyze                      确认本机版本实际使用的 DES 密钥
              2) keypair                      生成你自己的 RSA 密钥对
              3) patch --public public.pem    把公钥换进 navicat.exe
              4) serial                       算出序列号
              5) 断网启动 Navicat → 输入序列号 → 点「激活」→「手动激活」→ 复制请求码存成文件
              6) decrypt 看 DI → activate 签发激活码 → 粘回窗口

            提示：本程序只改二进制绕过授权校验，属学习/研究用途，商用请购买授权。

            """);
        return code;
    }
}

internal static class Errors
{
    public static int Fail(string message)
    {
        Console.Error.WriteLine($"[错误] {message}");
        return 1;
    }
}

/* ============================== 序列号：DES/ECB + Base32 ============================== */

internal static class SerialCodec
{
    /// <summary>已证实的 Navicat Base32 字母表（标准 RFC4648）。</summary>
    public const string EncodeTable = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>Navicat 12 时代遗留的 DES 密钥，实测存在于 17.3.x 的 libcc.dll 中。</summary>
    public static readonly byte[] LegacyDesKey = Convert.FromHexString("64ADF32FAEF21A27");

    /// <summary>17.3.x 实际使用的 DES 密钥（文件字节序；x64dbg 小端显示为 AE90457760B07FE9）。</summary>
    public static readonly byte[] Navicat17DesKey = Convert.FromHexString("E97FB060774590AE");

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int acc = 0, bits = 0;
        foreach (var b in data)
        {
            acc = (acc << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                sb.Append(EncodeTable[(acc >> bits) & 0x1F]);
            }
        }
        if (bits > 0)
            sb.Append(EncodeTable[(acc << (5 - bits)) & 0x1F]);
        return sb.ToString();
    }

    public static byte[] Decode(string text)
    {
        var clean = new string(text.Where(c => EncodeTable.IndexOf(char.ToUpperInvariant(c)) >= 0).ToArray());
        if (clean.Length == 0)
            throw new ArgumentException("序列号里没有有效字符");

        int byteCount = clean.Length * 5 / 8;
        var output = new byte[byteCount];
        int acc = 0, bits = 0, pos = 0;
        foreach (var c in clean)
        {
            acc = (acc << 5) | EncodeTable.IndexOf(char.ToUpperInvariant(c));
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output[pos++] = (byte)((acc >> bits) & 0xFF);
            }
        }
        return output;
    }

    /// <summary>每 4 字符一段：NAVG-BCJQ-3UYB-DLMU</summary>
    public static string Format(string raw) =>
        string.Join('-', Enumerable.Chunk(raw, 4).Select(g => new string(g)));

    /// <summary>
    /// 10 字节序列号负载：
    ///   b0,b1 = 68 2A  固定魔数（对应 cmp byte ptr [rax+1],2A），不参与加密
    ///   b2..b4         自由字节（帖子作者填 00 00 00）
    ///   b5,b6          语言  CE32=简中  AC88=英文  AA99=繁中
    ///   b7             产品/许可类型  0x65 = Premium 企业版
    ///   b8             高 4 位 = 主版本号，低 4 位 = 试用时长位
    ///   b9             期限权利  fb=30天 fc=90天 fd=365天 fe=不可转售 ff=站点许可
    /// b2..b9 共 8 字节做 DES/ECB，密文拼在魔数后，整体 Base32。
    /// </summary>
    public static string Create(byte[] desKey, byte[] load)
    {
        if (desKey.Length != 8) throw new ArgumentException("DES 密钥须 8 字节", nameof(desKey));
        if (load.Length != 10) throw new ArgumentException("序列号负载须 10 字节", nameof(load));
        if (load[0] != 0x68 || load[1] != 0x2A)
            throw new ArgumentException("负载前两字节须为 68 2A，否则 Navicat 直接判非法", nameof(load));

        var encrypted = ManagedDes.EncryptEcbBlock(desKey, load.AsSpan(2, 8));
        var raw = new byte[10];
        raw[0] = load[0];
        raw[1] = load[1];
        encrypted.CopyTo(raw, 2);
        return Format(Encode(raw));
    }

    /// <summary>反解序列号 → DES 加密前的 10 字节负载。</summary>
    public static byte[] Unwrap(byte[] desKey, string serial)
    {
        var raw = Decode(serial);
        if (raw.Length != 10)
            throw new ArgumentException($"序列号解码后是 {raw.Length} 字节，应为 10 字节");
        var plain = ManagedDes.DecryptEcbBlock(desKey, raw.AsSpan(2, 8));
        var load = new byte[10];
        load[0] = raw[0];
        load[1] = raw[1];
        plain.CopyTo(load, 2);
        return load;
    }
}

/* ================================ PE 定位 / 公钥提取 ================================ */

internal sealed class PeFile
{
    public required string Path { get; init; }
    public required byte[] Data { get; init; }
    public required Section[] Sections { get; init; }
    public int CertificateRva { get; init; }
    public int CertificateSize { get; init; }

    public readonly record struct Section(string Name, int VirtualAddress, int VirtualSize,
                                          int RawOffset, int RawSize);

    public static PeFile Load(string path)
    {
        var data = File.ReadAllBytes(path);
        if (data.Length < 0x40)
            throw new InvalidDataException($"{System.IO.Path.GetFileName(path)} 太小，不是 PE 文件");

        int pe = BitConverter.ToInt32(data, 0x3c);
        if (pe <= 0 || pe + 24 > data.Length || data[pe] != 'P' || data[pe + 1] != 'E')
            throw new InvalidDataException($"{System.IO.Path.GetFileName(path)} 没有 PE 头");

        ushort sectionCount = BitConverter.ToUInt16(data, pe + 6);
        ushort optionalSize = BitConverter.ToUInt16(data, pe + 20);
        int sectionHeader = pe + 24 + optionalSize;

        var sections = new List<Section>(sectionCount);
        for (int i = 0; i < sectionCount; i++)
        {
            int o = sectionHeader + i * 40;
            string name = Encoding.ASCII.GetString(data, o, 8).TrimEnd('\0');
            int vsize = BitConverter.ToInt32(data, o + 8);
            int vaddr = BitConverter.ToInt32(data, o + 12);
            int rsize = BitConverter.ToInt32(data, o + 16);
            int roff  = BitConverter.ToInt32(data, o + 20);
            sections.Add(new Section(name, vaddr, vsize, roff, rsize));
        }

        // 数据目录第 4 项 = Certificate Table（Security Directory），RVA 实为文件偏移
        int certRva = 0, certSize = 0;
        int dd = pe + 24 + 0x60; // PE32+ 的 data directory 起点
        if (dd + 5 * 8 <= data.Length)
        {
            certRva = BitConverter.ToInt32(data, dd + 4 * 8);
            certSize = BitConverter.ToInt32(data, dd + 4 * 8 + 4);
        }

        return new PeFile
        {
            Path = path,
            Data = data,
            Sections = sections.ToArray(),
            CertificateRva = certRva,
            CertificateSize = certSize,
        };
    }

    public int FileOffsetToRva(int fileOffset)
    {
        foreach (var s in Sections)
            if (s.RawOffset <= fileOffset && fileOffset < s.RawOffset + s.RawSize)
                return s.VirtualAddress + (fileOffset - s.RawOffset);
        throw new InvalidDataException($"文件偏移 0x{fileOffset:x} 不在任何节里");
    }

    public int RvaToFileOffset(int rva)
    {
        foreach (var s in Sections)
            if (s.VirtualAddress <= rva && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize))
                return s.RawOffset + (rva - s.VirtualAddress);
        throw new InvalidDataException($"RVA 0x{rva:x} 不在任何节里");
    }

    public Section? SectionOfOffset(int fileOffset) =>
        Sections.FirstOrDefault(s => s.RawOffset <= fileOffset && fileOffset < s.RawOffset + s.RawSize);
}

internal static class NavicatProbe
{
    /// <summary>cmp byte ptr [rax+1], 2A —— 校验 Base32 解码后第 2 字节是否为 '*'。</summary>
    public static readonly byte[] SerialMagicSignature = Convert.FromHexString("8078012A");

    /// <summary>lea r9, [rip+disp32]</summary>
    private static readonly byte[] LeaR9Rip = Convert.FromHexString("4C8D0D");

    public static readonly byte[] PubKeyHeader = Encoding.ASCII.GetBytes("-----BEGIN PUBLIC KEY-----");

    public static List<int> FindAll(byte[] haystack, byte[] needle, int max = int.MaxValue)
    {
        var hits = new List<int>();
        for (int i = 0; i + needle.Length <= haystack.Length && hits.Count < max; i++)
        {
            if (!haystack.AsSpan(i, needle.Length).SequenceEqual(needle)) continue;
            hits.Add(i);
        }
        return hits;
    }

    public sealed record DesKeyCandidate(int SignatureOffset, int LeaOffset, int KeyOffset,
                                         byte[] Key, string SectionName);

    /// <summary>
    /// 用特征码在 libcc.dll 里定位 DES 密钥：特征命中点向前后窗口内找
    /// lea r9,[rip+disp32]，按 RIP 相对寻址算出密钥地址（无需手工「倒序」）。
    /// </summary>
    public static List<DesKeyCandidate> LocateDesKeys(PeFile pe, int windowBefore = 0x80, int windowAfter = 0x80)
    {
        var results = new List<DesKeyCandidate>();
        var seen = new HashSet<int>();

        foreach (var sigOffset in FindAll(pe.Data, SerialMagicSignature))
        {
            int from = Math.Max(0, sigOffset - windowBefore);
            int to = Math.Min(pe.Data.Length - 7, sigOffset + windowAfter);
            for (int i = from; i <= to; i++)
            {
                if (!pe.Data.AsSpan(i, 3).SequenceEqual(LeaR9Rip))
                    continue;

                int rel = BitConverter.ToInt32(pe.Data, i + 3);
                int instructionRva = pe.FileOffsetToRva(i);
                int targetRva = instructionRva + 7 + rel;   // 下一条指令 = 本指令 + 7
                int keyOffset = pe.RvaToFileOffset(targetRva);
                if (keyOffset < 0 || keyOffset + 8 > pe.Data.Length)
                    continue;
                if (!seen.Add(keyOffset))
                    continue;

                var key = pe.Data[keyOffset..(keyOffset + 8)];
                results.Add(new DesKeyCandidate(sigOffset, i, keyOffset, key,
                    pe.SectionOfOffset(keyOffset)?.Name ?? "?"));
            }
        }
        return results;
    }

    public sealed record EmbeddedPublicKey(int Offset, string Pem, string RawPem, string SectionName);

    /// <summary>在 PE 里找以 PEM 形式存放的公钥块。</summary>
    public static List<EmbeddedPublicKey> LocatePublicKeys(PeFile pe)
    {
        var results = new List<EmbeddedPublicKey>();
        foreach (var at in FindAll(pe.Data, PubKeyHeader))
        {
            int end = IndexOf(pe.Data, Encoding.ASCII.GetBytes("-----END PUBLIC KEY-----"), at);
            if (end < 0) continue;
            end += "-----END PUBLIC KEY-----".Length;

            // RawPem 是文件里的字节原样（含 \r\n）；Pem 归一化成 \n 便于解析。
            // 做原地替换时必须以 RawPem 为长度与比对基准，否则会整体错位。
            string raw = Encoding.ASCII.GetString(pe.Data[at..end]);
            string pem = raw.Replace("\r\n", "\n");
            if (pem.Length is < 200 or > 2000) continue;
            results.Add(new EmbeddedPublicKey(at, pem, raw, pe.SectionOfOffset(at)?.Name ?? "?"));
        }
        return results;
    }

    private static int IndexOf(byte[] haystack, ReadOnlySpan<byte> needle, int start)
    {
        for (int i = start; i + needle.Length <= haystack.Length; i++)
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
                return i;
        return -1;
    }
}

/* ====================================== 子命令 ====================================== */

internal static class Commands
{
    private const string DefaultInstallDir = @"D:\Program Files\PremiumSoft\Navicat Premium 17";

    /* ------------------------------- selftest ------------------------------- */
    public static int SelfTest()
    {
        Console.WriteLine("=== 自检（期望值全部来自本机实测/真实序列号反解） ===");
        int failed = 0;

        void Check(string name, string expected, string actual)
        {
            bool ok = string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);
            Console.WriteLine($"  [{(ok ? "通过" : "失败")}] {name}");
            if (!ok)
            {
                Console.WriteLine($"         期望 {expected}");
                Console.WriteLine($"         实际 {actual}");
                failed++;
            }
        }

        var k12 = SerialCodec.LegacyDesKey;
        var k17 = SerialCodec.Navicat17DesKey;

        Check("DES 加密 (Navicat12 密钥)", "A1DFE00051EAF4B3",
            Convert.ToHexString(ManagedDes.EncryptEcbBlock(k12, Convert.FromHexString("000000CE3265C0FF"))));
        Check("DES 加密 (Navicat17 密钥)", "608930DD3011AD94",
            Convert.ToHexString(ManagedDes.EncryptEcbBlock(k17, Convert.FromHexString("D03749CE326510FF"))));
        Check("DES 解密回环", "D03749CE326510FF",
            Convert.ToHexString(ManagedDes.DecryptEcbBlock(k17, Convert.FromHexString("608930DD3011AD94"))));

        Check("Base32 解码（序列号去编码后）", "A1DFE00051EAF4B3",
            Convert.ToHexString(SerialCodec.Decode("NAVKDX7AABI6V5FT")[2..]));
        Check("Base32 编解码回环", "682A608930DD3011AD94",
            Convert.ToHexString(SerialCodec.Decode(SerialCodec.Encode(Convert.FromHexString("682A608930DD3011AD94")))));

        Check("序列号（17 密钥，真实样本）", "NAVG-BCJQ-3UYB-DLMU",
            SerialCodec.Create(k17, Convert.FromHexString("682AD03749CE326510FF")));
        Check("序列号（另一真实样本）", "NAVM-IKCH-CWNI-HS3Q",
            SerialCodec.Create(k17, Convert.FromHexString("682A987634CE32657526")));
        Check("序列号（引用1 的 DES 中间量）", "NAVK-DX7A-ABI6-V5FT",
            SerialCodec.Create(k12, Convert.FromHexString("682A000000CE3265C0FF")));

        // 反解：证明 E97F... 才是 17 的密钥
        var load = SerialCodec.Unwrap(k17, "NAVG-BCJQ-3UYB-DLMU");
        Check("反解负载含简中语言位 CE32", "CE32", Convert.ToHexString(load[5..7]));
        Check("反解负载产品字节", "65", Convert.ToHexString(load[7..8]));

        Console.WriteLine(failed == 0 ? "\n全部通过。" : $"\n{failed} 项失败。");
        return failed == 0 ? 0 : 1;
    }

    /* -------------------------------- analyze -------------------------------- */
    public static int Analyze(string[] args)
    {
        var dir = ResolveInstallDir(args);
        Console.WriteLine($"=== 只读分析: {dir}");

        var libcc = Path.Combine(dir, "libcc.dll");
        var exe = Path.Combine(dir, "navicat.exe");
        if (!File.Exists(libcc)) throw new FileNotFoundException($"找不到 {libcc}");
        if (!File.Exists(exe)) throw new FileNotFoundException($"找不到 {exe}");

        Console.WriteLine();
        Console.WriteLine($"navicat.exe  版本: {FileVersionOf(exe)}   大小: {new FileInfo(exe).Length:N0}");
        Console.WriteLine($"libcc.dll    版本: {FileVersionOf(libcc)}   大小: {new FileInfo(libcc).Length:N0}");
        Console.WriteLine($"libcc.dll    SHA256: {Sha256Of(libcc)}");

        var cc = PeFile.Load(libcc);
        Console.WriteLine();
        Console.WriteLine("--- libcc.dll 里的 DES 密钥（特征码 80 78 01 2A + lea r9,[rip+disp]） ---");
        var candidates = NavicatProbe.LocateDesKeys(cc);
        if (candidates.Count == 0)
            Console.WriteLine("  未命中特征码：这个版本的校验逻辑可能已改，需重新逆向。");

        foreach (var c in candidates)
        {
            string hex = Convert.ToHexString(c.Key);
            string tag = hex.SequenceEqual(Convert.ToHexString(SerialCodec.Navicat17DesKey))
                ? "  <- 17.3.x 实际使用（已用真实序列号反证）"
                : hex.SequenceEqual(Convert.ToHexString(SerialCodec.LegacyDesKey))
                    ? "  <- Navicat 12 遗留常量" : "";
            Console.WriteLine($"  特征@0x{c.SignatureOffset:x}  密钥@0x{c.KeyOffset:x} ({c.SectionName})  {hex}{tag}");
        }

        Console.WriteLine();
        Console.WriteLine("--- 序列号结构参考 ---");
        Console.WriteLine("  前两字节固定 68 2A  ->  序列号必以 NAV 开头");
        Console.WriteLine("  语言: CE32=简体中文  AC88=英文  AA99=繁体中文");
        Console.WriteLine("  产品: 0x65=Premium企业 0x66=Premium教育 0x67=Premium精简");
        Console.WriteLine("  第10字节: fb=30天 fc=90天 fd=365天 fe=不可转售 ff=站点许可");

        var ex = PeFile.Load(exe);
        Console.WriteLine();
        Console.WriteLine("--- navicat.exe 内置 RSA 公钥 ---");
        var keys = NavicatProbe.LocatePublicKeys(ex);
        foreach (var k in keys)
        {
            Console.WriteLine($"  PEM @文件偏移 0x{k.Offset:x}（节 {k.SectionName}，文件内 {k.RawPem.Length} 字节，归一化后 {k.Pem.Length} 字节）");
            var parsed = RsaKey.FromPem(k.Pem);
            Console.WriteLine($"  密钥长度: {parsed.N.BitLen()} 位，e = {parsed.E} (0x{parsed.E:x})");
            Console.WriteLine($"  Authenticode 签名: {(ex.CertificateSize > 0 ? "有（改动 navicat.exe 后会失效）" : "无")}");
            Console.WriteLine();
            foreach (var line in k.Pem.Split('\n'))
                Console.WriteLine("    " + line);
        }
        if (keys.Count == 0)
            Console.WriteLine("  未找到 PEM 公钥。");

        Console.WriteLine();
        Console.WriteLine("下一步: keypair 生成密钥对 → patch 换公钥 → serial 算序列号 → 断网激活");
        return 0;
    }

    /* -------------------------------- serial -------------------------------- */
    public static int Serial(string[] args)
    {
        var opt = Options.Parse(args);
        var desKey = opt.TryGet("key", out var keyHex)
            ? Convert.FromHexString(keyHex.Replace("0x", "").Replace(" ", ""))
            : SerialCodec.Navicat17DesKey;
        if (desKey.Length != 8) throw new ArgumentException("--key 须是 16 个十六进制字符（8 字节）");

        var load = new byte[10];
        load[0] = 0x68;
        load[1] = 0x2A;

        if (opt.TryGet("from", out var fromSn))
        {
            var src = SerialCodec.Unwrap(desKey, fromSn);
            Array.Copy(src, 2, load, 2, 8);
            Console.WriteLine($"以 {fromSn} 为模板，负载 = {Convert.ToHexString(load).UpperWithSpaces()}");
            if (opt.Flag("random"))
            {
                RandomNumberGenerator.Fill(load.AsSpan(2, 3));   // 三个自由字节全新随机
                Console.WriteLine("  --random：第 3~5 字节重新随机，得到一个结构相同但号码全新的序列号");
            }
        }
        else
        {
            string lang = opt.Get("lang", "zh");
            (load[5], load[6]) = lang.ToLowerInvariant() switch
            {
                "zh" or "zh_cn" or "cn" or "cs" => ((byte)0xCE, (byte)0x32),
                "en" or "english" => ((byte)0xAC, (byte)0x88),
                "zh_tw" or "zh-hk" or "cht" => ((byte)0xAA, (byte)0x99),
                _ => throw new ArgumentException($"--lang 无法识别: {lang}"),
            };
            load[7] = 0x65;                                   // Premium 企业版
            // 引用1 用「第 3/4/5 个 8 位数据」命名自由字节（1-based），
            // 对应 0-based 的 load[2] load[3] load[4]
            load[2] = opt.Hex("b3", 0x00);
            load[3] = opt.Hex("b4", 0x00);
            load[4] = opt.Hex("b5", 0x00);
            load[8] = opt.Hex("b9", 0xC0);                    // 高 4 位 = 版本号；17 下此处含义待实测
            load[9] = opt.Hex("b10", 0xFF);                   // 站点许可
            if (opt.Flag("random"))
                RandomNumberGenerator.Fill(load.AsSpan(2, 3)); // 只随机三个自由字节，其余按选项/默认
        }

        string serial = SerialCodec.Create(desKey, load);
        Console.WriteLine($"DES 密钥 : {Convert.ToHexString(desKey)}");
        Console.WriteLine($"负载(10B): {Convert.ToHexString(load).UpperWithSpaces()}");
        Console.WriteLine($"DES 输入 : {Convert.ToHexString(load[2..]).UpperWithSpaces()}");
        Console.WriteLine($"DES 输出 : {Convert.ToHexString(ManagedDes.EncryptEcbBlock(desKey, load.AsSpan(2, 8))).UpperWithSpaces()}");
        Console.WriteLine();
        Console.WriteLine($"序列号   : {serial}");
        if (opt.TryGet("out", out var snDir))
        {
            Directory.CreateDirectory(snDir);
            File.WriteAllText(Path.Combine(snDir, "serial.txt"), serial + Environment.NewLine);
            Console.WriteLine($"已写入   : {Path.Combine(snDir, "serial.txt")}");
        }
        Console.WriteLine();
        Console.WriteLine("注：第 9 字节高 4 位在引用1 里对应「版本 12」。Navicat 17 下程序是否真的校验");
        Console.WriteLine("    该字段、以及 17 用什么编码，帖子没写。若激活被拒，先试 --from <可用序列号>");
        Console.WriteLine("    照抄结构，或用 analyze 找到校验函数确认后改写这里。");
        return 0;
    }

    /* ------------------------------- keypair -------------------------------- */
    public static int KeyPair(string[] args)
    {
        var opt = Options.Parse(args);
        var outDir = opt.Get("out", Environment.CurrentDirectory);
        Directory.CreateDirectory(outDir);

        using var rsa = RSA.Create(2048);
        var privPem = Pem.Encode(rsa.ExportPkcs8PrivateKey(), "PRIVATE KEY");
        var pubPem = Pem.Encode(rsa.ExportSubjectPublicKeyInfo(), "PUBLIC KEY");

        var privPath = Path.Combine(outDir, "private.pem");
        var pubPath = Path.Combine(outDir, "public.pem");
        File.WriteAllText(privPath, privPem);
        File.WriteAllText(pubPath, pubPem);

        Console.WriteLine($"私钥: {privPath}");
        Console.WriteLine($"公钥: {pubPath}");
        Console.WriteLine();
        Console.WriteLine(pubPem.TrimEnd());
        Console.WriteLine();
        Console.WriteLine("接下来: patch --public \"" + pubPath + "\"");
        return 0;
    }

    /* ---------------------------- decrypt / activate ---------------------------- */
    public static int DecryptRequest(string[] args)
    {
        var (base64, opt) = ReadRequest(args);
        var key = RsaKey.FromPem(File.ReadAllText(opt.Require("private")));
        var (jsonText, openedPadding) = OpenRequest(key, base64, PickPadding(opt));
        Console.WriteLine();
        Console.WriteLine("解密结果: " + jsonText);
        Console.WriteLine();
        Console.WriteLine("字段: K=序列号  DI=设备识别码(换硬件会变)  P=平台");
        return 0;
    }

    public static int Activate(string[] args)
    {
        var (base64, opt) = ReadRequest(args);
        var key = RsaKey.FromPem(File.ReadAllText(opt.Require("private")));
        var (requestJson, openedPadding) = OpenRequest(key, base64, PickPadding(opt));
        Console.WriteLine("请求码明文: " + requestJson);

        var k = JsonValue(requestJson, "K") ?? throw new InvalidDataException("请求码里没有 K 字段");
        var di = JsonValue(requestJson, "DI") ?? throw new InvalidDataException("请求码里没有 DI 字段");
        var p = JsonValue(requestJson, "P");

        var name = opt.Get("name", "52pojie");
        var org = opt.Get("org", "52pojie.cn");

        var sb = new StringBuilder();
        sb.Append('{');
        sb.Append($"\"K\":\"{k}\", ");
        sb.Append($"\"N\":\"{name}\", ");
        sb.Append($"\"O\":\"{org}\", ");
        sb.Append($"\"DI\":\"{di}\"");
        if (opt.Flag("time"))
            sb.Append($", \"T\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}");   // 必须是整数，不能带引号
        sb.Append('}');
        var activationPlain = Encoding.UTF8.GetBytes(sb.ToString());

        Console.WriteLine("激活码明文: " + sb);
        var activationCode = ActivationRsa.PrivateEncrypt(key, activationPlain, openedPadding);
        Console.WriteLine();
        Console.WriteLine("=== 粘贴到 Navicat 激活窗口的激活码 ===");
        Console.WriteLine(activationCode);
        _ = p;
        return 0;
    }

    /* ------------------------------ patchscan ------------------------------ */
    public static int PatchScan(string[] args)
    {
        var opt = Options.Parse(args);
        var dir = ResolveInstallDir(args);
        var exe = Path.Combine(dir, "navicat.exe");
        int show = int.TryParse(opt.Get("show", "8"), out var n) ? Math.Clamp(n, 1, 64) : 8;

        var pe = PeFile.Load(exe);
        var keys = NavicatProbe.LocatePublicKeys(pe);
        if (keys.Count != 1)
            throw new InvalidDataException($"期望正好 1 个内置公钥，实际 {keys.Count} 个");

        var official = RsaKey.FromPem(keys[0].Pem);
        var modulus = official.N;
        var exponent = official.E;

        Console.WriteLine($"=== 一字节 patch 方案搜索（只读）: {exe}");
        Console.WriteLine($"  内置公钥 @0x{keys[0].Offset:x}，{modulus.BitLen()} 位，e = {exponent}");
        Console.WriteLine("  在模数 N 的 511 个十六进制位上逐个试改，找带小素因子的新 N…");

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var solutions = OneBytePatch.Search(modulus, exponent, show);
        sw.Stop();

        if (solutions.Count == 0)
        {
            Console.WriteLine("  没找到方案：可能需要放宽素数上限，或改用 keypair + patch 整块替换。");
            return 1;
        }

        Console.WriteLine();
        Console.WriteLine($"  共 {solutions.Count} 个方案（耗时 {sw.ElapsedMilliseconds} ms）：");
        foreach (var s in solutions)
        {
            bool ok = OneBytePatch.VerifyRoundTrip(s, exponent);
            Console.WriteLine($"    N[{s.ByteIndex}] {(s.IsHighNibble ? "高" : "低")}4位 " +
                              $"{s.OldNibble:X}->{s.NewNibble:X}   p = {s.SmallPrime}   往返自测: {(ok ? "通过" : "失败")}");
        }
        Console.WriteLine();
        Console.WriteLine("  注：patch 后的 N 可被秒分解，安全强度为零——自签自用无所谓。");
        Console.WriteLine($"  采用第一个方案直接落盘: patch1 \"{dir}\"");
        return 0;
    }

    /* ------------------------------- patchnew ------------------------------- */
    /// <summary>
    /// 用一把全新的 RSA-2048 密钥替换内置公钥。
    /// 落盘走"保形替换"：以文件里那份 PEM 为模板，只覆写 base64 正文，
    /// 首尾行、换行风格、有无尾随换行原样保留 —— 只要新公钥 base64 也是 392 字符
    /// （RSA-2048 必然如此），输出就与模板逐字节等长，.rsrc 零风险。
    /// </summary>
    public static int PatchNewKey(string[] args)
    {
        var opt = Options.Parse(args);
        var dir = ResolveInstallDir(args);
        var exe = Path.Combine(dir, "navicat.exe");
        if (!File.Exists(exe)) throw new FileNotFoundException($"找不到 {exe}");
        var outDir = opt.Get("out", Environment.CurrentDirectory);

        var pe = PeFile.Load(exe);
        var keys = NavicatProbe.LocatePublicKeys(pe);
        if (keys.Count != 1)
            throw new InvalidDataException($"期望在 navicat.exe 里找到 1 个内置公钥，实际 {keys.Count} 个");
        var target = keys[0];

        Console.WriteLine($"=== 全新密钥替换: {exe}");
        Console.WriteLine($"  当前内置公钥 @0x{target.Offset:x}（节 {target.SectionName}，{target.RawPem.Length} 字节）");
        var current = RsaKey.FromPem(target.Pem);
        bool currentIsPatched = (current.N % 53 == 0) || current.N < (BigInteger.One << 2047) * 0;  // 仅提示用
        Console.WriteLine($"  现内置模数 {current.N.BitLen()} 位，e = {current.E}" +
                          (IsObviouslyWeak(current.N) ? "  （看起来已被一字节 patch 过）" : "  （官方原始）"));

        using var rsa = RSA.Create(2048);
        var newSpki = rsa.ExportSubjectPublicKeyInfo();
        var newPkcs8 = rsa.ExportPkcs8PrivateKey();
        var newB64 = Convert.ToBase64String(newSpki);

        var newPem = OneBytePatch.ReplaceBase64KeepingLayout(target.RawPem, newSpki);
        var newBytes = Encoding.ASCII.GetBytes(newPem);
        if (newBytes.Length != target.RawPem.Length)
            throw new InvalidDataException(
                $"新 PEM {newBytes.Length} 字节 ≠ 原 {target.RawPem.Length} 字节，放弃替换");

        int textDiff = 0;
        var rawBytes = Encoding.ASCII.GetBytes(target.RawPem);
        for (int i = 0; i < newBytes.Length; i++) if (newBytes[i] != rawBytes[i]) textDiff++;
        Console.WriteLine($"  新生成 RSA-2048：SPKI {newSpki.Length} 字节，base64 {newB64.Length} 字符");
        Console.WriteLine($"  保形替换：PEM 文本逐字节等长 {newBytes.Length} 字节，{textDiff} 个字符不同");

        // 回读校验：装进去的必须正是这把新公钥
        var reread = RsaKey.FromPem(OneBytePatch.ReplaceBase64KeepingLayout(target.RawPem, newSpki));
        var expectN = new BigInteger(rsa.ExportParameters(false).Modulus!, isUnsigned: true, isBigEndian: true);
        if (reread.N != expectN)
            throw new InvalidDataException("回读公钥与新生成密钥不符，放弃落盘");

        var backup = ConfirmAndBackup(exe, opt.Flag("yes"));
        Console.WriteLine($"  备份: {backup}");

        newBytes.CopyTo(pe.Data, target.Offset);
        File.WriteAllBytes(exe, pe.Data);

        Directory.CreateDirectory(outDir);
        var privPath = Path.Combine(outDir, "private.pem");
        var pubPath = Path.Combine(outDir, "public.pem");
        File.WriteAllText(privPath, Pem.Encode(newPkcs8, "PRIVATE KEY"));
        File.WriteAllText(pubPath, Pem.Encode(newSpki, "PUBLIC KEY"));

        Console.WriteLine();
        Console.WriteLine("完成。这是一把与官方毫无关系的全新网对密钥：");
        Console.WriteLine($"  私钥: {privPath}");
        Console.WriteLine($"  公钥: {pubPath}");
        Console.WriteLine("  1) 私钥只在你手里（不像一字节 patch 那样与官方共享同一个 N 的骨架）。");
        Console.WriteLine("  2) Authenticode 签名已失效，属预期。");
        Console.WriteLine("  3) 现在起必须全程断网，并用这把私钥签发激活码。");
        Console.WriteLine("下一步：断网启动 Navicat → 输入 serial 的序列号 → 手动激活拿请求码");
        Console.WriteLine($"        → activate 请求码 --private \"{privPath}\"");
        Console.WriteLine($"  还原: restore \"{dir}\"");
        return 0;
    }

    /// <summary>粗略判断内置 N 是否像被一字节 patch 过（能被小素数整除）。</summary>
    private static bool IsObviouslyWeak(BigInteger n)
    {
        foreach (var p in new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53 })
            if ((n % p).IsZero) return true;
        return false;
    }

    /* ------------------------------- patch1 ------------------------------- */
    public static int PatchOneByte(string[] args)
    {
        var opt = Options.Parse(args);
        var dir = ResolveInstallDir(args);
        var exe = Path.Combine(dir, "navicat.exe");
        if (!File.Exists(exe)) throw new FileNotFoundException($"找不到 {exe}");
        var outDir = opt.Get("out", Environment.CurrentDirectory);
        int nth = int.TryParse(opt.Get("nth", "1"), out var nthValue) ? Math.Max(1, nthValue) : 1;

        var pe = PeFile.Load(exe);
        var keys = NavicatProbe.LocatePublicKeys(pe);
        if (keys.Count != 1)
            throw new InvalidDataException($"期望在 navicat.exe 里找到 1 个内置公钥，实际 {keys.Count} 个，需人工确认");
        var target = keys[0];

        var officialKey = RsaKey.FromPem(target.Pem);
        var modulus = officialKey.N;
        var exponent = officialKey.E;

        Console.WriteLine($"=== 一字节 patch: {exe}");
        Console.WriteLine($"  内置公钥 @0x{target.Offset:x}（节 {target.SectionName}，{target.RawPem.Length} 字节）");

        var solutions = OneBytePatch.Search(modulus, exponent, nth);
        if (solutions.Count < nth)
            throw new InvalidDataException($"只找到 {solutions.Count} 个方案，不够第 {nth} 个");
        var solution = solutions[nth - 1];

        if (!OneBytePatch.VerifyRoundTrip(solution, exponent))
            throw new InvalidDataException("内部错误：候选密钥三元组自洽性自检失败");

        Console.WriteLine($"  采用方案 #{nth}: N[{solution.ByteIndex}] " +
                          $"{(solution.IsHighNibble ? "高" : "低")}4位 " +
                          $"{solution.OldNibble:X} -> {solution.NewNibble:X}   （小素因子 p = {solution.SmallPrime}）");

        // 直接在官方 SPKI DER 上改一个 nibble：结构/长度/e/算法标识全不动
        var originalSpki = Pem.Decode(target.RawPem);
        var patchedSpki = OneBytePatch.PatchNibble(originalSpki, solution);

        int nStart = OneBytePatch.IndexModulusContent(originalSpki);
        int derDiff = 0, firstDerDiff = -1;
        for (int i = 0; i < originalSpki.Length; i++)
        {
            if (originalSpki[i] == patchedSpki[i]) continue;
            derDiff++;
            if (firstDerDiff < 0) firstDerDiff = i;
        }
        if (derDiff != 1)
            throw new InvalidDataException($"DER 出现 {derDiff} 处差异（应为 1），放弃落盘");

        // 保形替换：照抄模板的换行风格与首尾格式，保证逐字节等长
        var newPem = OneBytePatch.ReplaceBase64KeepingLayout(target.RawPem, patchedSpki);
        var newBytes = Encoding.ASCII.GetBytes(newPem);
        if (newBytes.Length != target.RawPem.Length)
            throw new InvalidDataException(
                $"新 PEM {newBytes.Length} 字节 ≠ 原 {target.RawPem.Length} 字节，放弃原地替换");

        int textDiff = 0, firstTextDiff = -1;
        for (int i = 0; i < newBytes.Length; i++)
        {
            if (newBytes[i] == Encoding.ASCII.GetBytes(target.RawPem)[i]) continue;
            textDiff++;
            if (firstTextDiff < 0) firstTextDiff = i;
        }

        Console.WriteLine($"  校验：DER {originalSpki.Length} 字节等长，恰好 1 字节差异 @0x{firstDerDiff:x}" +
                          $"（模数 N 区间 [{nStart}, {nStart + 257})，未触及算法标识/指数/长度字段）");
        Console.WriteLine($"  校验：PEM 文本 {newBytes.Length} 字节等长，{textDiff} 个 base64 字符不同（自第 {firstTextDiff} 个）");

        var backup = ConfirmAndBackup(exe, opt.Flag("yes"));
        Console.WriteLine($"  备份: {backup}");

        newBytes.CopyTo(pe.Data, target.Offset);
        File.WriteAllBytes(exe, pe.Data);

        Directory.CreateDirectory(outDir);
        var privPath = Path.Combine(outDir, "private.pem");
        var pubPath = Path.Combine(outDir, "public.pem");
        File.WriteAllText(privPath,
            OneBytePatch.ExportPrivatePem(solution, exponent, "\n"));
        File.WriteAllText(pubPath, Pem.Encode(patchedSpki, "PUBLIC KEY", "\n"));
        Console.WriteLine($"  新 N 的小素因子 p = {solution.SmallPrime}，私钥指数 d 已算出并写入 private.pem");
        Console.WriteLine($"  私钥: {privPath}");
        Console.WriteLine($"  公钥: {pubPath}");

        Console.WriteLine();
        Console.WriteLine("完成。现在 Navicat 用【改过的 N】验签，只有 private.pem 能签出它认的激活码。");
        Console.WriteLine("下一步：");
        Console.WriteLine("  1) 彻底断网（它会 UDP/123 校时 + 443 上报）");
        Console.WriteLine($"  2) 启动 Navicat，输入 serial 算出的序列号");
        Console.WriteLine("  3) 点「激活」→「手动激活」，把请求码存成文件 request.txt");
        Console.WriteLine($"  4) navicat-keygen activate request.txt --private \"{privPath}\"");
        Console.WriteLine("  5) 把输出的激活码粘回窗口");
        Console.WriteLine($"  还原: restore \"{dir}\"");
        return 0;
    }

    /// <summary>让生成的 PEM 在换行符风格上与文件里那份完全一致，保证等长可比对。</summary>
    private static string NormalizePemText(string pem, string referencePem)
    {
        var trimmed = pem.Replace("\r\n", "\n").TrimEnd('\n');
        // 原 PEM 若行宽/换行风格不同，这里只统一成逐 64 字符 + 与参考一致的行尾
        string newline = referencePem.Contains("\r\n") ? "\r\n" : "\n";
        return trimmed.Replace("\n", newline);
    }

    /* --------------------------------- patch --------------------------------- */
    public static int PatchPubKey(string[] args)
    {
        var opt = Options.Parse(args);
        var dir = ResolveInstallDir(args);
        var exe = Path.Combine(dir, "navicat.exe");
        if (!File.Exists(exe)) throw new FileNotFoundException($"找不到 {exe}");

        var pubPath = opt.Require("public");
        string newPem = File.ReadAllText(pubPath).Replace("\r\n", "\n").TrimEnd();
        if (!newPem.Contains("-----BEGIN PUBLIC KEY-----"))
            throw new InvalidDataException($"{pubPath} 不是 PUBLIC KEY PEM");

        var pe = PeFile.Load(exe);
        var existing = NavicatProbe.LocatePublicKeys(pe);
        if (existing.Count != 1)
            throw new InvalidDataException($"在 navicat.exe 里找到 {existing.Count} 个公钥，需人工确认替换目标");

        var target = existing[0];
        Console.WriteLine($"目标: {exe}");
        Console.WriteLine($"  内置公钥 @0x{target.Offset:x}（节 {target.SectionName}，{target.Pem.Length} 字节）");

        using var newRsa = RSA.Create();
        newRsa.ImportFromPem(newPem);
        var newBytes = EncodePemToFileForm(newPem, target.Pem.Contains("\r\n"));

        Console.WriteLine($"  新公钥 PEM {newBytes.Length} 字节");

        // 长度不同会移动后续资源，原地等长替换最稳妥
        if (newBytes.Length != target.RawPem.Length)
        {
            int diff = newBytes.Length - target.Pem.Length;
            Console.WriteLine();
            Console.WriteLine($"  [!] 长度相差 {diff:+#;-#;0} 字节。原地改写会破坏 .rsrc 里的资源长度字段。");
            Console.WriteLine("      推荐：生成只差 1~2 个字符的公钥（帖文引用3 的「RSA 一字节替换工具」思路），");
            Console.WriteLine("      或让新公钥不长于原公钥，短出的部分用换行/空白补齐。");
            if (newBytes.Length > target.Pem.Length)
                throw new InvalidDataException("新公钥比原公钥长，拒绝原地替换（会覆盖后续数据）。");
            newBytes = PadPemToLength(newBytes, target.Pem.Length, target.Pem.Contains("\r\n"));
            Console.WriteLine($"      已用换行补齐到 {newBytes.Length} 字节。");
        }

        var backup = ConfirmAndBackup(exe, opt.Flag("yes"));
        Console.WriteLine($"  备份: {backup}");

        var data = pe.Data;
        newBytes.CopyTo(data, target.Offset);
        File.WriteAllBytes(exe, data);

        Console.WriteLine();
        Console.WriteLine("完成。注意：");
        Console.WriteLine("  1) 数字签名已失效（Get-AuthenticodeSignature 会报 NotValid），属预期。");
        Console.WriteLine("  2) 现在起 Navicat 用你的公钥验签，激活码必须用配对的私钥签发。");
        Console.WriteLine("  3) 全程断网，否则它会走在线激活（你的私钥签不认）。");
        Console.WriteLine($"  还原: restore \"{dir}\"");
        return 0;
    }

    public static int Restore(string[] args)
    {
        var opt = Options.Parse(args);
        var dir = ResolveInstallDir(args);
        var exe = Path.Combine(dir, "navicat.exe");

        var backups = Directory.GetFiles(dir, "navicat.exe.bak-*")
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .ToList();
        if (backups.Count == 0)
            throw new FileNotFoundException($"{dir} 下没有 navicat.exe.bak-* 备份");

        var chosen = opt.TryGet("from", out var from) ? Path.Combine(dir, from) : backups[0];
        if (!File.Exists(chosen)) throw new FileNotFoundException($"找不到备份 {chosen}");

        Console.WriteLine($"用备份还原: {chosen}  ({new FileInfo(chosen).Length:N0} 字节)");
        if (!opt.Flag("yes") && !Confirm("navicat.exe 会被覆盖，继续?"))
        {
            Console.WriteLine("已取消。");
            return 1;
        }
        File.Copy(chosen, exe, overwrite: true);
        Console.WriteLine("已还原。");
        if (backups.Count > 1)
        {
            Console.WriteLine("其余备份仍保留：");
            foreach (var b in backups.Skip(1)) Console.WriteLine("  " + Path.GetFileName(b));
        }
        return 0;
    }

    /* -------------------------------- helpers -------------------------------- */
    private static string ResolveInstallDir(string[] args)
    {
        var positional = args.FirstOrDefault(a => !a.StartsWith('-') && Path.Exists(a) && Directory.Exists(a));
        var dir = positional ?? DefaultInstallDir;
        if (!Directory.Exists(dir))
            throw new DirectoryNotFoundException($"目录不存在: {dir}");
        return Path.GetFullPath(dir);
    }

    private static (string Base64, Options Opt) ReadRequest(string[] args)
    {
        var opt = Options.Parse(args);
        var source = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "-";
        string text = source == "-"
            ? Console.In.ReadToEnd()
            : File.ReadAllText(source);
        return (ActivationRsa.NormalizeBase64(text), opt);
    }

    /// <summary>逐个尝试填充方式解开请求码；返回明文与命中的填充。</summary>
    private static (string Json, ActivationRsa.RsaPadding Padding) OpenRequest(
        RsaKey key, string base64, ActivationRsa.RsaPadding? forced)
    {
        var order = forced is not null
            ? new[] { forced.Value }
            : new[] { ActivationRsa.RsaPadding.Pkcs1, ActivationRsa.RsaPadding.OaepSha1,
                      ActivationRsa.RsaPadding.OaepSha256, ActivationRsa.RsaPadding.None };

        var errors = new List<string>();
        foreach (var p in order)
        {
            // 请求码由程序用公钥 e 加密 -> 应优先用私钥 d 解；另一支作为兜底
                foreach (var usePublic in new[] { false, true })
            {
                try
                {
                    var plain = usePublic
                        ? ActivationRsa.PublicDecrypt(key, base64, p)
                        : ActivationRsa.PrivateDecrypt(key, base64, p);
                    var text = System.Text.Encoding.UTF8.GetString(plain);
                    if (text.Contains('"') && text.Contains(':'))
                    {
                        Console.WriteLine($"  [解开] 填充={p}，指数={(usePublic ? "公钥 e" : "私钥 d")}");
                        return (text, p);
                    }
                }
                catch (Exception ex) { errors.Add($"{p}/{(usePublic ? "e" : "d")}: {ex.Message}"); }
            }
        }
        Console.WriteLine("所有填充方式都没解出 JSON：");
        foreach (var e in errors.Take(8)) Console.WriteLine("  - " + e);
        Console.WriteLine("提示：请求码是 Navicat 用它【内置公钥】加密的。");
        Console.WriteLine("      要解开必须先把你的公钥 patch 进 navicat.exe（patch 子命令），");
        Console.WriteLine("      再用配对的 private.pem 来解。顺序错了必然解不开。");
        throw new InvalidDataException("请求码无法解密");
    }

    private static ActivationRsa.RsaPadding? PickPadding(Options opt) =>
        opt.Flag("oaep") ? ActivationRsa.RsaPadding.OaepSha1
        : opt.Flag("oaep256") ? ActivationRsa.RsaPadding.OaepSha256
        : opt.Flag("none") ? ActivationRsa.RsaPadding.None
        : opt.Flag("pkcs1") ? ActivationRsa.RsaPadding.Pkcs1
        : null;   // null = 自动逐个试四种填充


    private static string ExportPem(byte[] der, string label)
    {
        var sb = new StringBuilder();
        sb.Append("-----BEGIN ").Append(label).Append("-----\n");
        for (int i = 0; i < der.Length; i += 64)
            sb.Append(Convert.ToBase64String(der.Skip(i).Take(64).ToArray())).Append('\n');
        sb.Append("-----END ").Append(label).Append("-----\n");
        return sb.ToString();
    }

    private static byte[] EncodePemToFileForm(string pem, bool crlf)
    {
        var normalized = crlf ? pem.Replace("\n", "\r\n") : pem;
        return Encoding.ASCII.GetBytes(normalized);
    }

    private static byte[] PadPemToLength(byte[] pem, int length, bool crlf)
    {
        string filler = crlf ? "\r\n" : "\n";
        var sb = new StringBuilder(Encoding.ASCII.GetString(pem));
        while (sb.Length + filler.Length <= length) sb.Append(filler);
        var bytes = Encoding.ASCII.GetBytes(sb.ToString());
        if (bytes.Length == length) return bytes;
        var exact = new byte[length];
        bytes.AsSpan(0, length).CopyTo(exact);
        return exact;
    }

    private static string ConfirmAndBackup(string exe, bool assumeYes)
    {
        if (!assumeYes && !Confirm($"即将修改 {exe}\n  原文件签名会失效。继续?"))
            throw new OperationCanceledException("用户取消");

        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var backup = $"{exe}.bak-{stamp}";
        if (File.Exists(backup)) backup = $"{exe}.bak-{stamp}-{Random.Shared.Next(100, 999)}";
        File.Copy(exe, backup);
        return backup;
    }

    private static bool Confirm(string prompt)
    {
        Console.Write(prompt + " [y/N] ");
        var answer = Console.ReadLine();
        return answer is not null && (answer.Trim().Equals("y", StringComparison.OrdinalIgnoreCase)
                                   || answer.Trim() == "是");
    }

    private static string FileVersionOf(string path)
    {
        try { return System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileVersion ?? "?"; }
        catch { return "?"; }
    }

    private static string Sha256Of(string path)
    {
        using var s = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
    }

    /// <summary>
    /// 从激活/请求 JSON 里取字符串字段。手写解析以免引依赖，
    /// 并容忍 "K":"v" 与 "K": "v" 两种排版（Navicat 用后者）。
    /// </summary>
    private static string? JsonValue(string json, string field)
    {
        var match = Regex.Match(json, $"\"{Regex.Escape(field)}\"\\s*:\\s*\"([^\"]*)\"");
        return match.Success ? match.Groups[1].Value : null;
    }
}

/* ================================ 参数解析（极简） ================================ */

internal sealed class Options
{
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (a.StartsWith("--"))
            {
                string name = a[2..];
                if (i + 1 < args.Length && !args[i + 1].StartsWith("--"))
                {
                    o._values[name] = args[++i];
                    if (name == "from" && o._values.TryGetValue("from", out var f) && f.Length == 0)
                        o._flags.Add(name);
                }
                else o._flags.Add(name);
            }
            else if (a.StartsWith('-') && a.Length == 2)
            {
                string name = a[1..];
                if (i + 1 < args.Length && !args[i + 1].StartsWith("-"))
                    o._values[name] = args[++i];
                else o._flags.Add(name);
            }
        }
        return o;
    }

    public bool TryGet(string name, out string value) => _values.TryGetValue(name, out value!);
    public string Get(string name, string fallback) => _values.TryGetValue(name, out var v) ? v : fallback;

    public string Require(string name) =>
        _values.TryGetValue(name, out var v) && v.Length > 0
            ? v
            : throw new ArgumentException($"缺少必填参数 --{name}");

    public bool Flag(string name) => _flags.Contains(name);

    public byte Hex(string name, byte fallback)
    {
        if (!_values.TryGetValue(name, out var v)) return fallback;
        v = v.Replace("0x", "").Replace(" ", "").Trim();
        if (v.Length == 1) v = "0" + v;
        if (v.Length == 4 && name == "b10") v = v[2..];     // 允许写 "ff" 或 "0xff"
        return byte.Parse(v, System.Globalization.NumberStyles.HexNumber);
    }
}

internal static class StringExt
{
    /// <summary>把十六进制串每 2 字符加空格，便于对照字节。</summary>
    public static string UpperWithSpaces(this string hex) =>
        string.Join(' ', Enumerable.Chunk(hex.ToUpperInvariant(), 2).Select(g => new string(g)));
}
