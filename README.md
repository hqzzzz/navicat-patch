# Navicat 17.3.x 离线激活 (Windows)

Navicat Premium 17.3.12 验证通过。含 GUI 工具与方法文档（`skill/SKILL.md`）。

## 原理

| 环节 | 算法 | 位置 |
|---|---|---|
| 序列号 | DES-ECB，解密后校验结构字节 | DES key 明文存于 libcc.dll（17.3.12: `E97FB060774590AE`） |
| 请求码 | RSA-2048 公钥加密 `{"K","DI","P"}` | 公钥以 base64+逐字符插 `00` 存于 libcc.dll |
| 激活码 | RSA 私钥运算，PKCS#1 BT=01 填充 | 同上一把公钥 |

补丁为单字节：搜锚点 `4D 49 00 00 49 42 00 00`，向后 0x100 内搜 `51 61 00 00`，
改 `51`→`54`。base64 一个字符之差即更换模数。

在线激活屏蔽：断网，或 hosts 添加 `127.0.0.1 activate.navicat.com`。

## GUI (.NET 10 WinForms，无第三方依赖)

1. Patcher — Patch!：清注册信息（先 reg export 备份）→ 备份/校验 `libcc.dll.original`
   → 还原 → 锚点定位、打一字节 → 归档 `libcc.dll.cracked` → hosts。可重复执行。
2. KeyGen — 固定 Premium / 简体中文 / 17.3.12 参数，生成序列号。
3. Offline Activation — 私钥解请求码验证配对，BT=01 签发激活码。

预编译版: [Releases](https://github.com/hqzzzz/navicat-patch/releases/latest) — `NavicatKeygenGUI-win-x64.exe`（单文件自包含，免装 .NET）。

构建：

```
# 框架依赖版
dotnet publish gui/NavicatKeygenGUI.csproj -c Release -r win-x64 --self-contained false
# 单文件自包含版
dotnet publish gui/NavicatKeygenGUI.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true
```

## 目录

```
gui/    WinForms 源码
skill/  方法文档（版本迁移流程、调试要点、故障码）
tools/  CLI 参考实现
```

## 验证 (17.3.12, Win11 x64)

- libcc.dll 官方 SHA256 `35957d59…3394986`；patch 后全文唯一差异 @file `0x615ef44`
- 请求码解密结果与进程堆内明文一致
- 激活码验证通过

## License / Disclaimer

仅供学习研究，请支持正版 (PremiumSoft Navicat)。
