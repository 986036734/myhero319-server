# 3.19 主线 P0 阶段实施报告、阻断追踪与真实客户端隔离门禁（2026-12-15）

- **Git 分支**：`feat/p0-319-foundation`（基于冻结基线提交 `cd30435`）
- **主线版本**：`319_baseline`（单一主线；未动客户端原件；未开商城/VIP/社交/战斗；未填造任何 `UNOB-*` 缺失原版数据）
- **自写测试结果**：`24 / 24 PASS`（`test_myhero_319_p0_foundation.py` `6/6` + `test_myhero_319_gateway.py` `18/18`，且 TX 协议违规告警为 `0`）
- **真实 3.19 客户端结果**：**未启动（按要求停在真实客户端网络隔离与启动确认门禁）**

---

## 一、基线冻结与 28 条未归类指令收口

1. **冻结清单**：[`BASELINE_FREEZE.json`](myhero_baseline_audit_20261215/BASELINE_FREEZE.json) / [`BASELINE_FREEZE.md`](myhero_baseline_audit_20261215/BASELINE_FREEZE.md) 锁定 49 份文件 SHA-256（11 份 3.19 客户端原件 + 13 份协议与 `.proto` + 25 份审计产物），并在 `test_p0_gate0_frozen_baseline_hashes_intact` 中实现自动复核。
2. **「已建索引」与「已理解语义」显式分离**：已在 `BASELINE_FREEZE.md` 分表标明：100% 文件/行覆盖仅代表已建索引，不等于行为验证。
3. **剩余 28 条未归类指令清单**：[`uncategorized_28_opcodes.md`](myhero_baseline_audit_20261215/02_feature_matrix/uncategorized_28_opcodes.md)（`697 + 28 = 725` 全闭环），深查 P0/P1 相关性结论：
   - **真钱充值（3 条，永久硬拦截）**：`1a/01`（`C2S_RequestChargeCommand`）、`1a/02`（`S2C_SendBuyGoodsDataCommand`）、`18/25`（`S2C_NotifyChargeStepCommand`）——已在 P0 协议层永久拦截丢弃。
   - **P1 关注/可选（9 条）**：`01/0c..0e`（多区列表/排队，本机单区不阻塞）、`07/44`（`S2C_SendUserMapListCommand`，P1 核验地图解锁过滤）、`0e/1e`（准备房道具开关）、`0e/58/59/5e/5f`（准备房开闭背包状态广播）。
   - **经 MAP 符号实证不属于 P0/P1（2 条）**：`07/0b` 绑定 `SceneObjectDataManager::HandleHpData`（P4 战斗 HP 同步）；`0e/67` 绑定 `CakeRoomManager::HandlePlayerData`（P5 Mode 4 蛋糕房）。
   - **其余 14 条**：仅建索引，归属 P2/P4/P5/P6。

---

## 二、P0 阻断排查与修复记录（逐项按最早阻断点）

### 阻断 `P0-B1`：缺少 3.19 协议/Protobuf 底座与真钱充值硬拦截
- **证据编号**：`EV-0036`、`EV-0037`、`EV-0045`、`GAP-0005`
- **预期状态**：服务端具备 725 条 3.19 指令只读规格注册、11 份 `.proto`（66 Message）线格式往返编解码能力，并在网关层永久拦截 `1a/01`、`1a/02`、`18/25`。
- **实际状态（修复前）**：`server/myhero_319_gateway.py` 仅使用局部手写长度判断，未接入 725 指令表与 11 份 `.proto`，也未对 `1a/01` 做协议层硬拦截。
- **首次差异**：未加载 `myhero_319_protocol_spec.json` 与 `myhero_319_protos/*.proto`；收到 `1a/01` 仅落入普通 `unmapped_319` 而非安全拦截。
- **最小改动**：新增 [`server/myhero_319_protocol.py`](../../server/myhero_319_protocol.py)；在 [`server/myhero_319_gateway.py`](../../server/myhero_319_gateway.py) 接入 RX/TX `inspect_frame` 与 `DISABLED_REAL_MONEY_OPCODES` 硬拦截。
- **修复后复跑结果**：`725/725` 指令加载通过、`08/01` 18B 通过 / 2013 14B 拒绝、`04/14` 14B 通过 / 2013 5B 拒绝、`11/11` `.proto` 共 `66/66` Message 线格式往返全绿、`1a/01` 触发 `blocked_real_money_319` 丢弃。

### 阻断 `P0-B2`：表目录仅加载 4/76 张 `.tbl32` 且无外键与跨版本污染校验
- **证据编号**：`EV-0024`、`GAP-0010`
- **预期状态**：启动时校验 `tbl32.7z` 冻结哈希，只读加载全部 76 张表（8,639 行），执行外键校验并拦截 2013 物品 ID（如 `9994`）混入。
- **实际状态（修复前）**：`server/myhero_319_rooms.py` 中 `Catalog319` 仅读取 `GameMap/GameMode/CharacterLevel/KeyCharacter` 4 张表，未做哈希与外键核验。
- **首次差异（含实测发现）**：首次对全量 76 表运行 8 项外键核验时，7 项核心外键零报错，但 `GameMap.ModeType -> GameMode.ID` 暴露出 11 条非房间场景（`201..203` 准备房 `ModeType=3`、`207..208` `ModeType=17`、`301` 蛋糕休息室 `ModeType=4`、`801..805` 教学/特殊场景）使用 `GameMode` 之外的场景模式枚举。
- **最小改动**：新增 [`server/myhero_319_catalog.py`](../../server/myhero_319_catalog.py)（区分房间可选图外键必过与 11 条非房间场景模式透明登记，并强制校验 `LoginSignReward` ID 0 含 3.19 `9401` 且 3.19 `ItemBase` 不含 2013 `9994`）；在 [`server/myhero_319_rooms.py`](../../server/myhero_319_rooms.py) 将 `Catalog319` 挂载到 `default_catalog319()`。
- **修复后复跑结果**：`76/76` 表、`8,639/8,639` 行、`tbl32.7z` SHA-256 校验通过、8 项外键 `0` 断裂、11 条非房间场景枚举透明留档、版本防污染守卫通过。

### 阻断 `P0-B3`：3.19 碰撞网格解析器在 `square` / `renwuxuanze` / `null` 3 张图崩溃
- **证据编号**：`EV-0031`、`EV-0034`、`GAP-0012`
- **预期状态**：从 `319_baseline` 全部 34 张 `.osm` 无报错提取 `SceneCollision` 三角面、水体与静态实体锚点，并可对 `square.osm`、`ready_leyuan.osm`、`huangjincheng.osm` 查询地面高度。
- **实际状态（修复前）**：复用 `tools/preview_myhero_square_scene.py:mesh()` 遍历 34 张 3.19 OSM 时，33 个碰撞网格成功，但 `squareScene_000_collision.mesh`、`renwuxuanzeScene_803_collision.mesh`、`nulldx_kong_dimian_collision.mesh` 全部崩溃。
- **首次差异**：`squareScene_000_collision.mesh` 的 `M_SUBMESH (0x4000)` 头部声明长度 `1072`（至偏移 `1104`），但子块 `M_GEOMETRY (0x5000)` 实际延续至 `1158`（随后紧跟 `0x4010/0x9000/0xA000` 至文件尾 `1248`）。旧解析器按外层声明长度在 `1104` 截断，撞入顶点缓冲内部抛出 `ValueError: invalid chunk size at 1104`。
- **最小改动**：新增 [`server/myhero_319_world_index.py`](../../server/myhero_319_world_index.py)，按 OGRE `MeshSerializer_v1.40` 真实顺序流语义读取 `M_MESH`/`M_SUBMESH`/`M_GEOMETRY`，不信任被 OgreMax 少报的外层容器长度；只提取 OSM 静态实体原点，**不编造任何 `GAP-0001` 动态建筑/NPC 坐标**。
- **修复后复跑结果**：`34/34` 张 3.19 OSM、`36/36` 个碰撞网格零报错通过（`square/renwuxuanze/null` 均为 `12` 面，`huangjincheng` 为精确 `3,076` 面匹配 `EV-0034`）；`square` 碰撞体中心高度 `-2.603`、`ready_leyuan` 中心高度 `19.760`、`huangjincheng` 蓝王座高度 `17.481` / 红王座高度 `18.578` 均实测通过。

### 阻断 `P0-B4`：3.19 网关收发帧日志缺少协议名/长度核验与 TX 合规守卫
- **证据编号**：`FLT-01`、`FLT-02`
- **预期状态**：每条进入 `Game319` 的帧及每条未映射/发出的帧都带官方 3.19 协议名、期望长度和长度合规标记，方便 P1 直接按「最后一个一致步骤 → 第一处差异」定位。
- **实际状态（修复前）**：`game_319` / `unmapped_319` 仅输出十六进制 opcode 和实收字节数，无出站帧协议自检。
- **首次差异**：日志无法直接识别如 `08/01` 长度错位或非法出站帧。
- **最小改动**：在 [`server/myhero_319_gateway.py`](../../server/myhero_319_gateway.py) 增补 `command_name`、`expected_size`、`size_ok`、`known` 及 `tx_319_protocol_violation` 校验（完全保留旧日志字段名以兼容既有测试）。
- **修复后复跑结果**：`test_myhero_319_gateway.py` 18/18 通过，全程 `tx_319_protocol_violation count: 0`。

---

## 三、可复跑验证命令（全部在本机离线运行，不启动游戏）

```powershell
cd C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a
D:\python\python.exe -m unittest -v tests/test_myhero_319_p0_foundation.py
D:\python\python.exe -m unittest -v tests/test_myhero_319_gateway.py
D:\python\python.exe tools/check_myhero_319_isolation.py
```

---

## 四、真实客户端验收方案与网络隔离硬检查（当前停在此门禁）

### 4.1 自动化隔离检查实测结果（`tools/check_myhero_319_isolation.py`，退出码 `2` = **未通过 OS 级隔离门禁**）

| 检查项 | 实测结果 | 说明 |
|---|---|---|
| 3.19 客户端原件（`artifacts/myhero_319_baseline`）未被修改 | **PASS** | 11 份原件 SHA-256 与 `BASELINE_FREEZE.json` 100% 一致 |
| 服务端仅绑定本机回环 | **PASS** | `HOST = 127.0.0.1`（Login `17319` / Game `17320` / HTTP `18319`） |
| 本地副本（`artifacts/myhero_319_local`）配置全部指向 `127.0.0.1` | **PASS** | `config.ini`、`core.ini`、`weiduan.ini`、`ServerList.html/txt`、`myhero.ini` 零外部 URL，`.myhero319-local` 指纹一致 |
| 本地副本运行时残留文件检查 | **WARN** | 存在上次运行的残留文件 `TencentShare.htm`、`user.ini`（启动前应清理） |
| **二进制与 Lua 硬编码外网地址风险** | **BLOCK** | `MyHeroes.exe` 硬编码回退 IP `115.238.129.105`、`10.1.101.232`、`10.1.101.6` 与 `get.adobe.com`；`EngineCore.dll` 含 18 个外网 URL（`game.cy2009.com`、微博/QQ 分享等）；3 个 Lua 文件含 `qqgameappcdn.qq.com` / `weibo.com` / `t.qq.com` / `sohu.com` |
| **Windows 防火墙出站硬阻断规则** | **FAIL（首个剩余阻断）** | 当前系统内 **0 条**针对 `artifacts\myhero_319_local\MyHeroes.exe` 的出站阻止规则；仅靠 `.ini` 重定向**无法保证**触发回退逻辑或误点分享按钮时零外联 |

### 4.2 解除隔离阻断的标准做法（需您确认后在管理员权限下执行）

1. **添加仅限定于本地客户端副本的 Windows 防火墙出站阻断规则**（不改客户端原件、不影响其他程序；本机 `127.0.0.1` 放行，其他所有远端 IP 一律出站拦截）：
   ```powershell
   $exe = "C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a\artifacts\myhero_319_local\MyHeroes.exe"
   New-NetFirewallRule -DisplayName "MyHero319-LocalCopy-Allow-Loopback" -Direction Outbound -Program $exe -RemoteAddress 127.0.0.1 -Action Allow
   New-NetFirewallRule -DisplayName "MyHero319-LocalCopy-Block-External" -Direction Outbound -Program $exe -RemoteAddress Any -Action Block
   ```
   *(注：在 Windows 防火墙中 Block 规则优先于 Allow，更稳妥的做法是单条 Block 规则配合排除回环范围 `0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255`，如下)*：
   ```powershell
   $exe = "C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a\artifacts\myhero_319_local\MyHeroes.exe"
   New-NetFirewallRule -DisplayName "MyHero319-LocalCopy-Block-NonLoopback" -Direction Outbound -Program $exe -RemoteAddress 0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255 -Action Block
   ```
2. **清理本地副本运行时残留**：仅删除副本内的 `artifacts\myhero_319_local\TencentShare.htm` 与 `user.ini`（不动 `myhero_319_baseline`），重新运行 `tools/check_myhero_319_isolation.py` 确认退出码变为 `0`。

### 4.3 真实 3.19 客户端验收方案（待您确认隔离后才执行）

1. **启动本机服务端**：以独立测试库运行 `python tools/myhero_319_local.py serve`（仅监听 `127.0.0.1:17319/17320/18319`）。
2. **注册纯测试账号**：访问 `http://127.0.0.1:18319/register` 注册测试账号（绝不使用真实历史账号或密码）。
3. **单端真机验证（门禁 G1 + G2）**：启动 `artifacts/myhero_319_local/MyHeroes.exe`，核验：
   - 客户端 `exe_*.log` 成功完成登录、选角、进入 `square.osm`；
   - 服务端日志零 `game_319_login_rejected`、零 `tx_319_protocol_violation`、零外部外联；
   - 采集并核对实机发出的每一条 `unmapped_319`（带官方指令名），作为 **P1 复测 `FLT-01/02` 的直接输入**。
4. **验收结束后停服并归档日志**，再决定是否进入 P1（账号 → 广场/大厅 → 房间全链路）。
