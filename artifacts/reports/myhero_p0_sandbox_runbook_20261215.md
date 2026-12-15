# 3.19 P0 真实客户端 Windows Sandbox 隔离验收手册（方案 A）

> **状态基线**：`feat/p0-319-foundation`（基于 `0516f5b`），客户端原件（`myhero_319_baseline`）、旧副本（`myhero_319_local` 含 `TencentShare.htm` / `user.ini`）与旧日志 **100% 原样保留未改动**。

---

## 一、已准备并校验的专用沙盒输入/输出结构

目录：`C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a\artifacts\sandbox_319_g1g2\`

| 宿主机路径 | 沙盒内路径 | 权限 | 内容与隔离说明 |
|---|---|---|---|
| `artifacts\sandbox_319_g1g2\input_ro` | `C:\sbx_in` | **ReadOnly (`true`)** | 仅含：由原件按清单逐文件 SHA-256 核验新建的干净 3.19 副本、最小服务端/工具 Python 文件、76 张 `.tbl32` + `tbl32.7z`、725 指令协议规格、11 份 `.proto`、`scene_starts.json` 及 3 个沙盒内脚本。**不含**整个仓库、`.git`、宿主机用户目录、旧库、旧日志、`TencentShare.htm`、`user.ini` 或任何凭据 |
| `D:\python` | `C:\sbx_python` | **ReadOnly (`true`)** | 纯净 Python 3.14 运行时（`google.protobuf` 与 `numpy` 均位于 `D:\python\Lib\site-packages`，不映射 `C:\Users\wangr`） |
| `artifacts\sandbox_319_g1g2\output_rw` | `C:\sbx_out` | **ReadWrite (`false`)** | 专用**空**导出目录，仅在 `03_export_sanitized_logs.py` 剥离口令/MD5/票据/token 后写入脱敏日志 |

**`.wsb` 安全项强制配置**（[`myhero_319_g1g2.wsb`](../sandbox_319_g1g2/myhero_319_g1g2.wsb)）：
- `<Networking>Disable</Networking>`（彻底断开沙盒虚拟网卡）
- `<ClipboardRedirection>Disable</ClipboardRedirection>`（禁用剪贴板重定向）
- `<VGpu>Enable</VGpu>`（按您最新批准启用 vGPU，避免老版 Direct3D9 游戏因图形初始化失败卡住）
- `<ProtectedClient>Enable</ProtectedClient>`、`<AudioInput>Disable</AudioInput>`、`<VideoInput>Disable</VideoInput>`、`<PrinterRedirection>Disable</PrinterRedirection>`
- **无 `<LogonCommand>`**：不自动启动游戏或服务端。

---

## 二、宿主机启用 Windows Sandbox（需管理员权限 + 重启一次）

因当前终端非管理员（`IsAdmin=False`），且本机尚未启用 `Containers-DisposableClientVM`（`C:\Windows\System32\WindowsSandbox.exe` 不存在），请在您方便时用**管理员身份打开 PowerShell** 执行：

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart
```

- 观察输出确认 `RestartNeeded : True` 后，**由您手动保存工作并重启电脑一次**（本工具不执行任何强制重启）。
- 重启完成后，用以下命令复核 Sandbox 已启用：
  ```powershell
  Test-Path "C:\Windows\System32\WindowsSandbox.exe"
  ```
  返回 `True` 即确认 **「Sandbox 已启用」**。

---

## 三、重启后：沙盒内隔离验证与 G1/G2 实测步骤

1. **双击或命令启动沙盒**（不会自动运行游戏）：
   ```powershell
   Start-Process "C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a\artifacts\sandbox_319_g1g2\myhero_319_g1g2.wsb"
   ```
2. **步骤 1（沙盒内先过隔离门禁，不通过则立刻停止）**：
   在沙盒内打开 PowerShell 运行：
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\sbx_in\sandbox_scripts\01_prepare_and_verify_isolation.ps1
   ```
   核查 4 项（**绝不向旧服 IP 或真实支付域名发送任何探测**）：
   - 仅查沙盒本地网卡与路由表（`Get-NetAdapter` / `Get-NetRoute` / `Get-NetIPAddress`）：确认无活动非回环网卡、无 `0.0.0.0/0` 或 `::/0` 默认路由、无非回环可路由 IP；
   - 确认 `C:\sbx_in` 写探针失败（严格只读）；
   - 将 `C:\sbx_in` 完整复制到沙盒内部可写目录 `C:\sbx_work`；
   - 校验干净副本 `.myhero319-local` 指纹，并验证沙盒内部 `127.0.0.1` 端口 `17319 / 17320 / 18319` 可绑定。
   - **全部通过才记为「隔离检查通过」**；任意一项失败立即终止，不启动客户端、不改用宿主机、不放宽隔离。
3. **步骤 2（沙盒内启动本机 3.19 服务端）**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\sbx_work\sandbox_scripts\02_start_server_in_sandbox.ps1
   ```
   确认输出监听 `127.0.0.1:17319 / 17320 / 18319`。
4. **步骤 3（沙盒内用纯测试账号执行 G1/G2）**：
   - 在沙盒内访问 `http://127.0.0.1:18319/register` 注册纯测试账号（例如 `sbxtest01`）；
   - 手动运行 `C:\sbx_work\artifacts\myhero_319_local\MyHeroes.exe`，使用纯测试账号登录、创角并进入广场（`square.osm`）；
   - **若因 `<VGpu>Disable</VGpu>` 触发 D3D9 渲染初始化失败**：立即停下并导出脱敏日志，先向您报告错误日志后再由您决定是否批准启用 vGPU，不擅自更改 `.wsb`。
5. **步骤 4（导出脱敏日志后关闭沙盒）**：
   ```powershell
   C:\sbx_python\python.exe C:\sbx_work\sandbox_scripts\03_export_sanitized_logs.py
   ```
   确认 `output_rw` 仅含脱敏日志（口令/MD5/票据/token 均已替换为 `[REDACTED]`）后，直接关闭沙盒窗口即可 100% 销毁沙盒内运行状态。

---

## 四、回滚方式

- 沙盒内运行态：关闭 Windows Sandbox 窗口即瞬时彻底清除；
- 宿主机专用隔离目录：直接删除 `artifacts\sandbox_319_g1g2\`（不影响原件、不影响旧副本 `myhero_319_local`）；
- 若需关闭系统 Windows Sandbox 功能（管理员 PowerShell）：
  ```powershell
  Disable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -NoRestart
  ```
