using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace NavicatKeygen;

/// <summary>
/// 「一字节 patch N」：不整块替换公钥，只把官方模数 N 的**一个十六进制位**改掉，
/// 使新的 N 带一个小素因子 p，于是 N = p·q 可分解，我们就能自己算出 d 并签发激活码。
///
/// 好处（对比「生成一对新密钥再整块替换」）：
///   · N 仍是 256 字节 → DER 长度不变 → PEM 文本长度**逐字符不变**，
///     可以原地覆盖 navicat.exe 里那段 PEM，完全不动 .rsrc 的资源长度字段。
///   · 改动只有 1 个字符，肉眼可核对，出问题时回滚也容易。
///
/// 代价（作者自己也写明了）：一字节 patch 后的 N 必然不安全（能被秒分解）。
/// 对我们的用途无所谓 —— 本来就只是自签自用，不需要保密性。
///
/// 思路与参数语义参考 https://github.com/nszy007/rpatch
/// </summary>
internal static class OneBytePatch
{
    /// <summary>素数上限：太小可能找不到方案，太大 gcd 乘积变慢。实测 1000 足够。</summary>
    private const int PrimeSieveMax = 1000;

    private const int MillerRabinRounds = 12;

    public sealed record Solution(
        int NibbleIndex,          // N 大端字节数组里的第几个 nibble（0 = 最高位）
        int ByteIndex,
        bool IsHighNibble,
        byte OldNibble,
        byte NewNibble,
        BigInteger SmallPrime,
        BigInteger LargePrime,
        BigInteger PrivateExponent,
        BigInteger NewModulus,
        byte[] NewModulusBytes);

    /// <summary>
    /// 扫描 N 的每个 nibble，找出让 N 出现小素因子、且 p、q 都真为素数、
    /// 且 gcd(e, φ) = 1（保证 d 存在）的方案。
    /// </summary>
    public static List<Solution> Search(BigInteger modulus, BigInteger exponent, int wanted = 8)
    {
        if (modulus.Sign < 0) throw new ArgumentOutOfRangeException(nameof(modulus));
        var primes = SmallPrimes(PrimeSieveMax);
        BigInteger primorial = 1;
        foreach (var p in primes) primorial *= p;

        int byteLen = (BitLen(modulus) + 7) / 8;
        var original = modulus.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (original.Length != byteLen)
        {
            var padded = new byte[byteLen];
            original.CopyTo(padded, byteLen - original.Length);
            original = padded;
        }

        var results = new List<Solution>();
        int nibbleCount = byteLen * 2;

        for (int k = 1; k < nibbleCount && results.Count < wanted; k++)   // k=0 是最高位，别动它
        {
            int byteIndex = k / 2;
            bool high = k % 2 == 0;
            int shift = high ? 4 : 0;
            byte oldNibble = (byte)((original[byteIndex] >> shift) & 0xF);

            for (byte newNibble = 0; newNibble <= 0xF && results.Count < wanted; newNibble++)
            {
                if (newNibble == oldNibble) continue;

                var candidate = (byte[])original.Clone();
                candidate[byteIndex] = (byte)((candidate[byteIndex] & ~(0xF << shift)) | (newNibble << shift));
                var n = new BigInteger(candidate, isUnsigned: true, isBigEndian: true);
                if (BitLen(n) != BitLen(modulus)) continue;   // 必须保持 2048 位

                // 先用 gcd(N, 素数乘积) 快速筛掉「没有任何小素因子」的绝大多数候选
                if (BigInteger.GreatestCommonDivisor(n, primorial) == 1) continue;

                foreach (var p in primes)
                {
                    if (!Divides(n, p)) continue;
                    var q = n / p;
                    if (BitLen(q) < BitLen(modulus) - 12) continue;  // q 太短说明 patch 到了低位垃圾
                    if (BigInteger.GreatestCommonDivisor((p - 1) * (q - 1), exponent) != 1) continue;
                    if (!IsProbablePrime(p) || !IsProbablePrime(q)) continue;

                    BigInteger phi = (p - 1) * (q - 1);
                    var d = ModInverse(exponent, phi);
                    if (d <= 0) continue;

                    results.Add(new Solution(k, byteIndex, high, oldNibble, newNibble,
                        p, q, d, n, candidate));
                    break;
                }
            }
        }
        return results;
    }

    /// <summary>
    /// 在官方公钥的 SPKI DER 里定位模数 INTEGER 的内容起点（含 ASN.1 前导 0x00 的那 257 字节）。
    /// </summary>
    public static int IndexModulusContent(byte[] spkiDer)
    {
        for (int i = 0; i + 4 < spkiDer.Length; i++)
        {
            if (spkiDer[i] != 0x02) continue;
            int len, header;
            if (spkiDer[i + 1] == 0x82) { len = (spkiDer[i + 2] << 8) | spkiDer[i + 3]; header = 4; }
            else if (spkiDer[i + 1] == 0x81) { len = spkiDer[i + 2]; header = 3; }
            else if (spkiDer[i + 1] < 0x80) { len = spkiDer[i + 1]; header = 2; }
            else continue;
            if (len is 256 or 257) return i + header;
        }
        throw new InvalidDataException("在公钥 DER 里找不到 256/257 字节的模数 INTEGER");
    }

    /// <summary>
    /// 直接在官方 SPKI DER 的副本上改掉 N 的那一个 nibble。
    /// 结构、长度、算法标识、指数字节全部原样保留，差异恰好 1 字节。
    /// </summary>
    public static byte[] PatchNibble(byte[] originalSpki, Solution solution)
    {
        int nStart = IndexModulusContent(originalSpki);
        // INTEGER 内容可能带一个 ASN.1 前导 0x00（避免被读成负数）。
        // solution.ByteIndex 是相对纯 256 字节 N 的下标，因此这里要跳过那个 0x00。
        int nDataStart = nStart + (originalSpki[nStart] == 0x00 ? 1 : 0);
        var patched = (byte[])originalSpki.Clone();
        int byteIndex = nDataStart + solution.ByteIndex;
        int shift = solution.IsHighNibble ? 4 : 0;
        if (byteIndex >= patched.Length)
            throw new InvalidDataException("patch 位置越界");

        byte actualOld = (byte)((patched[byteIndex] >> shift) & 0xF);
        if (actualOld != solution.OldNibble)
            throw new InvalidDataException(
                $"DER 偏移 0x{byteIndex:x} 处的 nibble 是 {actualOld:X}，与搜索时的 {solution.OldNibble:X} 不符");

        patched[byteIndex] = (byte)((patched[byteIndex] & ~(0xF << shift)) | (solution.NewNibble << shift));

        var modulus = new BigInteger(patched.AsSpan(nDataStart, 256), isUnsigned: true, isBigEndian: true);
        if ((modulus & ((BigInteger.One << 2048) - 1)) != (solution.NewModulus & ((BigInteger.One << 2048) - 1)))
            throw new InvalidDataException("patch 后的模数与搜索得到的新 N 不符");

        return patched;
    }

    /// <summary>
    /// 保形替换：以文件里那份 PEM 文本为模板，只把 base64 正文换成新的，
    /// 头尾行、换行符风格、有无尾随换行一律照抄。这样只要 DER 等长，
    /// 输出必然与原文件逐字节等长，可安全原地覆盖。
    /// </summary>
    public static string ReplaceBase64KeepingLayout(string templatePem, byte[] newDer)
    {
        const string B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
        int bodyFrom = templatePem.IndexOf('\n', StringComparison.Ordinal) + 1;
        int bodyTo = templatePem.LastIndexOf("-----END", StringComparison.Ordinal);
        if (bodyFrom <= 0 || bodyTo <= bodyFrom)
            throw new InvalidDataException("PEM 模板结构异常，无法定位 base64 正文");

        var chars = templatePem.ToCharArray();
        string newB64 = Convert.ToBase64String(newDer);

        // 只把"是 base64 字母表字符"的位置逐个覆写；CR、LF、首尾行全部原样保留。
        // 因此只要 DER 等长（→ base64 等长），输出必然与模板逐字节等长。
        var slots = new List<int>();
        for (int i = bodyFrom; i < bodyTo; i++)
            if (B64.IndexOf(chars[i]) >= 0) slots.Add(i);

        if (slots.Count != newB64.Length)
            throw new InvalidDataException(
                $"模板可容纳 {slots.Count} 个 base64 字符，新的需要 {newB64.Length} 个，无法等长替换");

        for (int k = 0; k < slots.Count; k++) chars[slots[k]] = newB64[k];
        return new string(chars);
    }

    /// <summary>私钥 PEM（PKCS#8，手工 DER —— CNG 不接受这种小素因子的密钥）。</summary>
    public static string ExportPrivatePem(Solution solution, BigInteger exponent, string newline) =>
        Pem.Encode(Der.Pkcs8PrivateKey(solution.NewModulus, exponent, solution.PrivateExponent,
                                        solution.SmallPrime, solution.LargePrime),
                   "PRIVATE KEY", newline);

    /// <summary>自检：用求出的 d/e 做一轮 RSA 往返，确认密钥三元组自洽。</summary>
    public static bool VerifyRoundTrip(Solution s, BigInteger exponent)
    {
        BigInteger m = 0x5DE1C0DE;                       // 任意小于 N 的测试值
        var c = BigInteger.ModPow(m, s.PrivateExponent, s.NewModulus);
        return BigInteger.ModPow(c, exponent, s.NewModulus) == m;
    }

    /* ------------------------------- 数论小工具 ------------------------------- */

    private static bool Divides(BigInteger n, int p) => (n % p).IsZero;

    /// <summary>BigInteger 的正整数位长（.NET 的 BigInteger 没有 BitLength/BitCount）。</summary>
    private static int BitLen(BigInteger value)
    {
        if (value.IsZero) return 0;
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        int leading = 0;
        while (leading < bytes.Length && bytes[leading] == 0) leading++;
        if (leading == bytes.Length) return 0;
        byte first = bytes[leading];
        int bits = 0;
        while (first != 0) { bits++; first >>= 1; }
        return bits + (bytes.Length - leading - 1) * 8;
    }

    private static List<int> SmallPrimes(int max)
    {
        var sieve = new bool[max + 1];
        var primes = new List<int>();
        for (int i = 2; i <= max; i++)
        {
            if (sieve[i]) continue;
            primes.Add(i);
            for (long j = (long)i * i; j <= max; j += i) sieve[(int)j] = true;
        }
        return primes;
    }

    private static readonly int[] Witnesses =
        { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97 };

    private static bool IsProbablePrime(BigInteger x)
    {
        if (x < 2) return false;
        foreach (var small in Witnesses)
        {
            if (x == small) return true;
            if (x % small == 0) return false;
        }

        var d = x - 1;
        int s = 0;
        while (d.IsEven) { d >>= 1; s++; }

        for (int round = 0; round < MillerRabinRounds; round++)
        {
            var a = Witnesses[round % Witnesses.Length];
            var y = BigInteger.ModPow(a, d, x);
            if (y == 1 || y == x - 1) continue;
            bool passed = false;
            for (int r = 1; r < s; r++)
            {
                y = BigInteger.ModPow(y, 2, x);
                if (y == x - 1) { passed = true; break; }
            }
            if (!passed) return false;
        }
        return true;
    }

    /// <summary>扩展欧几里得求模逆。</summary>
    public static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        var (g, x, _) = ExtendedGcd(Mod(a, m), m);
        if (g != 1) throw new ArithmeticException($"{a} 在模 {m} 下不可逆");
        return Mod(x, m);
    }

    private static (BigInteger g, BigInteger x, BigInteger y) ExtendedGcd(BigInteger a, BigInteger b)
    {
        BigInteger oldR = a, r = b, oldS = 1, s = 0, oldT = 0, t = 1;
        while (r != 0)
        {
            var q = BigInteger.DivRem(oldR, r, out var rem);
            (oldR, r) = (r, rem);
            (oldS, s) = (s, oldS - q * s);
            (oldT, t) = (t, oldT - q * t);
        }
        return (oldR, oldS, oldT);
    }

    private static BigInteger Mod(BigInteger a, BigInteger m)
    {
        var r = a % m;
        return r.Sign < 0 ? r + m : r;
    }
}

/* ============================== DER 手工编码 ============================== *
 * 只用到这一点点 DER 写出能力。为什么不交给 BCL：一字节 patch 后 p 可能小到 53，
 * 而 BCL 在 Windows 上把 RSA 参数交给 CNG，CNG 会拒绝这种"奇异"密钥
 * （实测 0xc1000001）。我们后续只做 BigInteger.ModPow，不需要 CNG 认可。
 * ========================================================================== */

internal static class Der
{
    private static byte[] Tagged(byte tag, byte[] content)
    {
        var list = new List<byte> { tag };
        if (content.Length < 0x80) list.Add((byte)content.Length);
        else
        {
            var lenBytes = new List<byte>();
            for (int v = content.Length; v > 0; v >>= 8) lenBytes.Insert(0, (byte)(v & 0xFF));
            list.Add((byte)(0x80 | lenBytes.Count));
            list.AddRange(lenBytes);
        }
        list.AddRange(content);
        return list.ToArray();
    }

    public static byte[] Sequence(params byte[][] children)
    {
        var content = new List<byte>();
        foreach (var c in children) content.AddRange(c);
        return Tagged(0x30, content.ToArray());
    }

    /// <summary>INTEGER：正数且高位置 1 时补 0x00，否则会被读成负数。</summary>
    public static byte[] Integer(BigInteger value)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length == 0) bytes = new byte[] { 0 };
        if ((bytes[0] & 0x80) != 0) bytes = new byte[] { 0 }.Concat(bytes).ToArray();
        return Tagged(0x02, bytes);
    }

    public static byte[] BitString(byte[] content)
    {
        var bytes = new byte[content.Length + 1];
        bytes[0] = 0;                                  // 未使用位数
        content.CopyTo(bytes, 1);
        return Tagged(0x03, bytes);
    }

    public static byte[] OctetString(byte[] content) => Tagged(0x04, content);

    /// <summary>rsaEncryption = 1.2.840.113549.1.1.1，参数 NULL。</summary>
    public static byte[] RsaAlgorithmIdentifier() => Sequence(
        Tagged(0x06, new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 }),
        new byte[] { 0x05, 0x00 });

    /// <summary>PKCS#8 私钥：version 0 + rsaEncryption + OCTET STRING(RSAPrivateKey)。</summary>
    public static byte[] Pkcs8PrivateKey(BigInteger n, BigInteger e, BigInteger d,
                                         BigInteger p, BigInteger q)
    {
        var rsaPrivateKey = Sequence(
            Integer(BigInteger.Zero), Integer(n), Integer(e), Integer(d),
            Integer(p), Integer(q),
            Integer(d % (p - 1)), Integer(d % (q - 1)),
            Integer(ModInverse(q, p)));
        return Sequence(Integer(BigInteger.Zero), RsaAlgorithmIdentifier(), OctetString(rsaPrivateKey));
    }

    public static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        a = Mod(a, m);
        var (g, x, _) = ExtendedGcd(a, m);
        if (g != 1) throw new ArithmeticException("模逆不存在");
        return Mod(x, m);
    }

    private static (BigInteger g, BigInteger x, BigInteger y) ExtendedGcd(BigInteger a, BigInteger b)
    {
        BigInteger oldR = a, r = b, oldS = 1, s = 0, oldT = 0, t = 1;
        while (r != 0)
        {
            var q = BigInteger.DivRem(oldR, r, out var rem);
            (oldR, r) = (r, rem);
            (oldS, s) = (s, oldS - q * s);
            (oldT, t) = (t, oldT - q * t);
        }
        return (oldR, oldS, oldT);
    }

    private static BigInteger Mod(BigInteger a, BigInteger m)
    {
        var r = a % m;
        return r.Sign < 0 ? r + m : r;
    }
}
