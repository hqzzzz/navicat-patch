---
name: navicat-offline-crack
description: Navicat Premium Windows 16/17.x（17.3.12 实测）离线激活：定位 libcc.dll 内混淆存储的 RSA 激活公钥，单字节补丁替换密钥对，DES 生成序列号，私钥签发激活码。含已验证的失败路径，避免重复排查。
---

# Navicat 离线激活流程

标注约定：`[难点]` 排查耗时项；`[坑]` 已实际踩过的错误做法，勿重复。

## 1. 结构

| 环节 | 算法 | 说明 |
|---|---|---|
| 序列号 | DES-ECB 单块 | 密文为 base32 序列号去 `68 2A`('h*') 前缀；DES key 明文存于 libcc.dll（旧版 `64ADF32FAEF21A27`，17.x `E97FB060774590AE`）。解密通过后进入激活流程 |
| 请求码 | RSA-2048 公钥加密 | 明文 `{"K":"<序列号去横线>","DI":"<机器码>","P":"WIN"}`。公钥存于 libcc.dll |
| 激活码 | RSA 私钥运算，PKCS#1 BT=01 填充 | 响应 `{"K","DI","N","O","T"}`；T 为到期时间（unix 秒），N/O 为显示用户名/组织 |

- `[坑]` 17.3.12 请求码使用的公钥**不是** `navicat.exe .rsrc` 里那把 PEM（那把属旧版 license-file 校验链）。在 exe 上找激活公钥会全部落空。
- `[坑]` 请求码是公钥加密：判卷必须用私钥 d 还原（`pow(c,d,N)`），`pow(c,e,N)` 对任何候选 N 都呈现随机，据此下"密钥不在本文件"的结论是错的。
- `[坑]` 激活码填充 BT=02（加密语义）被客户端拒绝，报 `90030001-1`。必须 BT=01 签名语义（`00 01 FF..FF 00`），对应 BouncyCastle `Pkcs1Encoding.Init(true, 私钥)`。
- `[坑]` 请求码与序列号必须同轮配对：用旧序列号的请求码配新注册（或反之）→ `90030001-1`。清注册信息后必须重新走完整流程取新请求码。
- 在线激活屏蔽：断网，或 hosts 加 `127.0.0.1 activate.navicat.com`（libcc 内硬编码 `https://activate.navicat.com/AD9111206.php`）。联网且未屏蔽时走在线分支，离线断点/流程都不会命中。

## 2. 序列号

10 字节，Base32(RFC4648) 后按 4 字符分组：

```
[0..1] 68 2A
[2..4] 随机
[5..6] 语言: cn = CE 32, en = AC 88
[7]    产品: Premium = 65, SQLite = 78
[8]    版本: 17.x = 10
[9]    FF
```

后 8 字节经 DES-ECB(key) 加密后置于前缀之后。真机接受该序列号（进入手动激活并出请求码）即 DES 链正确。

## 3. 定位激活公钥

`[难点]` 本节是全过程最大耗时点。存储形态非标准：**base64 文本，每字符后插 `00 00`**（类 UTF-16 但逐字节错位），且运行时才拼装。

以下静态搜索在 17.3.12 上全部 0 命中（已验证，勿再尝试）：
- 明文 DER（`30820122`/`3082010A`）、PEM、base64（`MII`/`MIIB`）、`AQAB`、模数 hex 文本
- 单字节 XOR、加性移位、8~26 字节循环 XOR（用已知 SPKI 骨架反推密钥）
- 已知 DES/AES 密钥解密后搜 DER 结构
- 512-hex 文本窗口搜模数
- 进程堆内存暴破（344MB 全读）：明文 m 加任何填充（PKCS1/OAEP/LE）搜索——m 加密后即释放，仅剩 JSON 明文
- `.text` 段 `lea rip` 引用与高熵 256B 块求交——拼装型存储无单块可引
- 运行时 libcc 内存镜像与磁盘逐节 diff——除 ASLR 重定位外无差异（不产生解密缓冲，或缓冲区不驻留）

正确锚点（文件字节）：

```
anchor1 = 4D 49 00 00 49 42 00 00    "MI..IB.."  公钥串起点，全文件唯一
anchor2 = 51 61 00 00                  "Qa.."      补丁点，anchor1 后 0x100 内
```

17.3.12 实测：anchor1 @ `0x615eeac`，anchor2 @ `0x615ef44`，补丁 = 该字节 `51`→`54`。

验证方法：从 anchor1 起按「ASCII 白名单、跳过 00」提取 base64，解码取尾 256 字节即模数 N。

`[坑]` 第三方教程给的偏移/特征串随版本漂移（17.3.2 为 `E8 EC 82 51 FF B2 53` 的 `53→54`；17.3.3 偏移 `0x062bE750` 等），跨版本直接套用必失败。锚点模式（MI..IB..）比偏移稳定。

单字节替换原理：选取密钥对，其模数 N 的 base64 存储与官方仅差一个字符（差异位置即补丁点）。生成配对密钥：随机取 p（含小素因子可提高命中率），求 q 使 N'=p·q 落在该字符可表示的区间。也可直接用社区密钥（Navicat17Cracker 内置 2048bit PEM，补丁点 Q→T）。

`[坑]` 运行时校验链是「公钥验激活码」：只要 patch 点选对，请求码解密必须能出 JSON；若解不出，先查密钥对配对与 patch 是否真写进文件（hash 对比），再怀疑格式。

锚点随版本变化的排查顺序：
1. 搜 anchor1（不唯一时按 .rdata 段筛选）；与候选密钥 base64 串比对，取唯一差异字符处为补丁点（不一定改成 T）。
2. 静态无果时动态定位：搜 JSON 模板片段 `{"K":"` / `, "DI":"`（同样插 00），.pdata(unwind) 定界引用函数，反汇编列外部 call；调试器在**所有**引用函数入口下 int3（引用同一数据的函数往往有一批，只挂其一可能永不命中——17.3.12 实测 23 个）；step-over 逐 call 记录寄存器与指向内存，公钥装载点必经。或 x64dbg 在请求码窗口挂起搜内存。

## 4. 补丁

- `[坑]` Navicat 运行中写 libcc.dll/navicat.exe 会损坏文件（写失败残留半截）。操作前确认进程已退出。
- 原子写（.tmp + rename）。
- 保留 `libcc.dll.original`（官方原件）与 `libcc.dll.cracked`（破解副本）；重复执行 = 从原件还原后重打补丁，保证幂等。
- `[坑]` 原件备份必须来自未破解状态（按锚点判别）。把已 patch 的文件当原件存档，等于永久丢失官方基准。
- 文件 diff 应恰好 1 字节；多于 1 字节即错。
- 注册信息存于 `HKCU\Software\PremiumSoft\NavicatPremium\Registration17X*`；重跑完整激活流程前删除该键（删除前 reg export 备份）。

## 5. 激活码签发

```python
# 解请求码（验证 patch 生效）
m = pow(int.from_bytes(b64decode(req),'big'), d, n).to_bytes(256,'big')
plain = m[m.find(b'\x00',2)+1:]        # -> {"K":"...","DI":"...","P":"WIN"}

# 生成激活码（BT=01 + d 运算）
resp = '{"K":"%s", "DI":"%s", "N":"%s", "O":"%s", "T":2298472123}' % (K,DI,user,org)
em   = b'\x00\x01' + b'\xff'*(256-3-len(resp)) + b'\x00' + resp.encode()
code = b64encode(pow(int.from_bytes(em,'big'), d, n).to_bytes(256,'big'))
# 自检: pow(code, e, n) == em
```

`[坑]` 社区密钥（含 Navicat17Cracker PEM）为多素数 CRT 私钥：.NET `ImportFromPem` 报 ASN1 corrupted；BouncyCastle 2.x 校验拒"small prime factor"。纯 BigInteger 手写 n/e/d 运算最省事（n/e/d 直接从 PEM 里解出硬编码）。

## 6. 迁移新版本

1. 备份 libcc.dll / navicat.exe，记录 SHA256、版本、段表。
2. 搜 DES key → 序列号 → 真机验证出请求码。
3. 搜 anchor1，与候选密钥 base64 比对确定补丁点。
4. 补丁 → 私钥解请求码（应见 `{"K":`）→ BT=01 签发 → 真机激活。
5. 故障对应：`90030001` = 填充类型错 / 明文结构不符 / 请求码与序列号不同轮；解不出 JSON = 密钥不配对或 patch 未生效；弹在线激活 = 未断网 / hosts 未生效 / 未重启 Navicat；序列号被拒 = DES key 或版本字节变化。
6. 参考：github.com/0xca60e/Navicat17Cracker（密钥与填充细节以源码为准，README 信息量低）。

## 7. Windows 调试器要点（ctypes）

`[难点]` 纯 ctypes 调试器在 Win11 + Python 3.13 上的已踩错误，全部需按下列处理：

- `GetCurrentProcess()` 必须 `restype=c_void_p`：默认 c_int 把伪句柄截断，表现为 Read/Write 报 err 6/299、attach 报 err 87。稳妥做法 `OpenProcess(PROCESS_ALL_ACCESS)` 真句柄。
- 被调试进程代码页 `WriteProcessMemory` 前先 `VirtualProtectEx(PAGE_EXECUTE_READWRITE)`；否则写入静默成功但 written=0。写完必须回读确认。
- 事件码：EXCEPTION=1, EXIT_PROCESS=0, CREATE_PROCESS=3, LOAD_DLL=5, UNLOAD_DLL=6（LOAD_DLL 不是 6）。
- `DebugSetProcessKillOnExit(False)` 要在 attach 前设置，否则调试器退出连带杀掉 Navicat。
- attach 前用 Toolhelp 枚举目标模块可能失败（err 87/299）；attach 后用 `K32EnumProcessModulesEx(LISTALL)` 最可靠。
- CONTEXT_FULL 固定 `0x10001F`，混入 EXTRA 位导致 GetThreadContext 失败。
- 调试器被强杀后目标进程可能成为僵尸：taskkill/WMI/NtTerminate 全部拒绝（进程停于异常待处理状态且无人恢复），只能重启清除。
- 断点未命中时先检查执行流是否走了在线激活分支（联网时 UI 不经过离线函数），再怀疑偏移错误。
