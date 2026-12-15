# ⑤ 对照测试、故障基线与排查规程（3.19 主线 / 隔离 2013 对照）

> **边界声明**：本文件为本轮只读取证基线产物，**未在本轮启动任何客户端或连接任何服务器**。所有故障样本均取自现有磁盘留存的历史运行日志与本地原型测试日志；文中所列复现与验收入口供后续重构阶段（P0～P7）按序执行。
> **核心铁律**：**自写测试脚本 / 假客户端通过 ≠ 真实 `MyHeroes.exe` 兼容**；**摸清基线 ≠ 服务端可玩完成**。所有版本结论严格按来源隔离，严禁把 `2013_v3` 的报文偏移或结构体直接套用于 `319_baseline`。

---

## 1. 固定基准测试对象（Pinned Client & Asset Hashes）

后续任何“对照测试 / 回归测试”开始前，必须先核对下表 SHA-256，确保测试对象未漂移：

### 1.1 主线目标版本：`319_baseline`（推荐唯一重构主线）

| 文件相对路径（基于 `artifacts/myhero_319_baseline/`） | 大小（字节） | SHA-256 | 作用与核对要求 |
|---|---:|---|---|
| `MyHeroes.exe` | `2,143,232` | `6150d1fa556aeff7dc1046fe8dbd8258241bbe2557b9e378a282fd44b8ee600e` | 3.19 主程序原件（只读，严禁修改） |
| `EngineCore.dll` | `12,020,736` | `1421485781b65b3d53affdf58fddc8c6d76afbac83c21892bd744b25731bb9ac` | 3.19 协议编解码、11 份内嵌 `.proto` 与场景核心 |
| `config.ini` | `548` | `ee1c064188efdc29e7aeb64cc3f6bbe3bdba30b6bf4499f249529fe8227e7b1f` | 3.19 原始服务器入口配置（本地联调需在独立副本改 IP，严禁改原件） |
| `resource/core.dat` | `157,058` | `55e68a5e6a404f52c6949755ac11f92e5649df911468a21d2af0417a48aaf403` | XOR `0xF1` ZIP 核心引导包（38 成员） |
| `resource/table/tbl32.7z` | `103,470` | `8090964fe1d6df7b0c1042713e3ecb92928ba90b77a4274e76b73f266fdca683` | 76 张 `.tbl32` 核心数值表（8,639 条记录） |
| `exe_220307155609230.log` | `2,688,895` | `b9e7746b3fbc178a6a26b2749ccbcb6d3d5a583224e0068546e667b238c5fe91` | 2022-03-07 真实线上客户端运行日志（含断线重连与玛雅黄金城） |

### 1.2 独立对照版本：`2013_v3_runtime_baseline`（仅用于历史差异对照，不混入 3.19 协议）

| 文件相对路径（基于 `artifacts/myhero_original_baseline_v3/`） | 大小（字节） | SHA-256 | 隔离说明 |
|---|---:|---|---|
| `MyHeroes.exe` | `598,016` | `e15a08e25cc30f85abc047d1b92f9179ba57affd7e85fe64a196faaffafb0eef` | 2013 旧版客户端，与 3.19 协议长度多处不兼容（`EV-0006/0007`, `EV-0036/0037`） |
| `EngineCore.dll` | `10,770,568` | `38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00` | 2013 旧版引擎，`08/01` 为 14B、`04/14` 为 5B |
| `config.ini` | `16,376` | `686f643012b0812a77733550d76c102cb2bbd587d5305659aadc7d6f5188fc7e` | 2013 完整入口配置 |
| `Data.index.txt` | `145,576` | `18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6` | LZMA 压缩双 CRC32 索引（6,426 成员，564 条缺文件名见 `UNOB-08`） |

---

## 2. 固定故障基线样本（4 组真实留存样本）

每组样本锁定「日志来源、SHA-256、具体行号与原文摘录、最后一个一致步骤、第一处差异、根因分类与对应证据」。

### 样本 `FLT-01`：3.19 游戏服登录被拒（31B 密码截断）+ 准备房按开始/移动卡死
- **来源分类**：`319_local_runtime`（2026-12-14 本地 3.19 原型测试日志，非官方运营日志）
- **日志文件**：`artifacts/runtime_319/local319_20261214_230633_241710.err.log`（`69,203` 字节，SHA-256：`d6eeab5760c9afab192733f1fd984e9d1223ed3b4719b1cee93c6bf33190f78b`）
- **关键日志原文摘录**：
  ```text
  L21:  {"conn_id": 4, "digest_format_ok": true, "event": "game_319_login_rejected", "layout_ok": true, "native_slot": true, "zone_ok": true}
  L69:  {"command": "070a", "conn_id": 9, "event": "unmapped_319", "length": 142}
  L104: {"command": "0403", "conn_id": 9, "event": "game_319", "length": 30, "phase": "PREPARE_ROOM"}
  L105: {"command": "0403", "conn_id": 9, "event": "unmapped_319", "length": 30}
  L142: {"command": "0e17", "conn_id": 9, "event": "game_319", "length": 2, "phase": "PREPARE_ROOM"}
  L143: {"command": "0e17", "conn_id": 9, "event": "unmapped_319", "length": 2}
  ```
- **最后一个一致步骤**：
  1. 登录分支：`01/02` 通过 LoginServer 校验并返回 `01/03`（`accountName` 在偏移 `+68`，`EV-0006`），客户端成功发起 GameServer 连接且 `layout_ok=true, zone_ok=true`。
  2. 房间分支：客户端在 `conn_id=9` 成功进入 `PREPARE_ROOM` 并发送 `04/1a` 场景加载完成确认（`L102-L103` `scene_319_ack`）。
- **第一处差异**：
  1. `L21`：客户端 `Relogin/Login` 写入的 32 字符 MD5 被客户端 `strncpy` 截断为 `31 字节 + \0`（`EV-0008`），原型服按 32 字节严格比对导致 `game_319_login_rejected`。
  2. `L105 / L143`：准备房内客户端发送的 30 字节 `04/03`（`C2S_RequestMoveUserCommand`，`EV-0035`）与 2 字节 `0e/17`（`C2S_RequestStartPKCommand`）全部落入 `unmapped_319`，玩家按「开始游戏」无任何响应，彻底卡在准备房。
- **根因分类**：**字段理解有误（31B 截断未适配）+ 链路未到达（核心路由缺失）**。
- **后续复现/回归检查点**：验证 `01/03 -> GameLogin` 接受 31B 截断摘要且兼容完整摘要；进入准备房后点击移动与开始游戏，确认服务端正确下发 `04/04`（33B）与 `04/14`（14B）。

---

### 样本 `FLT-02`：3.19 实机对局会话 15 个真实未映射指令清单
- **来源分类**：`319_local_runtime`（2026-12-14 晚间 3.19 实机完整会话，成功切入广场→准备房→战斗场景并切回）
- **日志文件**：`artifacts/runtime_319/local319_20261214_232744_486991.err.log`（`824,084` 字节，SHA-256：`ed928d3e640645b31e7c4ea28650f70d947022261fe6db66a166924a7bf921c`）
- **实测已抵达的正确步骤**：
  - `L134` 成功收到 `BATTLE` 阶段 `scene_319_ack`；
  - `L696/L698/L702/L1339` 成功完成 `04/2c`（33B 跳跃移动）与 `04/2d`（36B）/ `04/04`（33B）广播；
  - `L1805 -> L1831 -> L1834 -> L1844` 成功完成 `04/14`（14B）切回准备房、再次 `0e/17` 开局并进入下一场战斗。
- **第一处差异（15 个真实实机发出的 `unmapped_319` 指令）**：

| 十六进制指令 | 3.19 协议名（来自 `myhero_319_protocol_spec.json`） | 出现次数 | 首次行号 | 所属模块与实际影响 |
|---|---|---:|---:|---|
| `04/47` | `C2S_RequestUserTurnCommand` (3B) | 287 | L136 | 角色原地转向未广播，其他客户端朝向滞后 |
| `07/73` | `C2S_SetFuctionUsedCommand` (6B) | 21 | L38 | 新手/功能引导已读标记未持久化 |
| `07/31` | `C2S_CloseWindowCommand` (3B) | 8 | L58 | 窗口关闭通知未记录 |
| `0a/01` | `C2S_RequestCreateClubCommand` (70B) | 7 | L2813 | 创建公会请求无响应（`GAP-0008`） |
| `0d/27` | `C2S_RequestRecommandUserListCommand` (2B) | 3 | L40 | 推荐好友列表空白 |
| `07/6a` | `C2S_SendClientSysDataCommand` (4B) | 3 | L2835 | 客户端硬件/系统遥测包被丢弃 |
| `08/24` | `C2S_RequestOffCliffCommand` (2B) | 2 | L2756 | 跌落悬崖自杀/重返点未触发 |
| `02/15` | `C2S_RequestIntoCommonMatchCommand` (2B) | 1 | L2847 | 进入普通快速匹配队列无响应 |
| `07/30` | `C2S_OpenWindowCommand` (3B) | 1 | L2786 | 窗口打开上报未记录 |
| `07/64` | `C2S_RequestLoginSignRewardCommand` (2B) | 1 | L2807 | 签到领奖请求无响应（且需注意 3.19 ID 0 = `9401`，`EV-0024`） |
| `0a/09` | `C2S_RequestClubListCommand` (2B) | 1 | L2811 | 公会列表空白 |
| `0e/11` | `C2S_RequestSetMapCommand` (17B) | 1 | L2913 | 房主切换地图未生效 |
| `0e/47` | `C2S_RequestIntoRestRoomCommand` (2B) | 1 | L2805 | 返回休息室/准备室请求被忽略 |
| `0e/77` | `C2S_RequestKillMeCommand` (2B) | 1 | L2772 | 卡死脱离（自杀复活）请求无响应 |
| `12/09` | `C2S_RequestNewMailListCommand` (2B) | 1 | L2831 | 邮件列表不刷新 |

- **根因分类**：**链路未到达（服务端尚未实现对应 3.19 子协议路由）**。
- **补充对照**：次日日志 `local319_20261215_094008_362720.err.log`（`245,822` 字节，SHA-256：`e5eba1b568557ffa24727a0096db96870d73e7b802e13c72fcf12a1e8bab5f92`）中 `unmapped_319` 已缩减至 3 个（`07/31`, `07/6a`, `07/73`），说明此类基线表可直接量化每个迭代的协议覆盖进展。

---

### 样本 `FLT-03`：2013 v3 原型机经典缺陷样本（仅作跨版本教训对照）
- **来源分类**：`2013_v3_local_runtime`（旧版 2013 原型服务端日志，**严禁与 3.19 协议结论混用**）
- **日志文件**：`artifacts/runtime/myhero_gateway.wave29.stderr.log`（`2,289,786` 字节，SHA-256：`881ba346eb0f4f789008ef2483035420850b1a95f69717191c9ca758d55afc9d`）
- **关键日志原文摘录**：
  ```text
  L3285: {"conn_id": 5, "event": "gameplay_request_rejected", "reason": "material object must be kind 3", "request_command": 19}
  L6603: {"conn_id": 5, "event": "battle_pickup_rejected", "obj_id": 1409286162, "obj_kind": 3, "reason": "ground weapon is outside the local pickup range"}
  ```
- **最后一个一致步骤**：玩家已进入战斗场景并成功触发 `C2S 04/13`（command 19，拾取/抱起地面对象）或拾取地面职业武器。
- **第一处差异**：
  1. `L3285`：服务端硬编码只允许 `obj_kind == 3`（材料/装备）走拾取路径，将 `kind == 2`（小炸弹/炸药桶）及公主抱起对象一并拒绝；
  2. `L6603`：服务端记录的地面对象坐标与客户端实际显示坐标存在偏差，导致客户端已贴近物体按下 `E` 键却被服务端以 `outside the local pickup range` 拒绝。
- **根因分类**：**字段理解有误（对象类型枚举 `obj_kind` 划分过窄）+ 坐标权威基准未统一（客户端模型原点 vs 特效引导点 vs 交互中心，见 `EV-0031`/`EV-0033`）**。
- **对 3.19 重构的警示**：3.19 的场景对象编码（`SceneObj.id` / `NpcBase.ID` / `ItemBase.ID`）与 `04/13` 结构体必须在 P4/P5 阶段先对照 `EngineCore.dll` 与 `04_sample_chains.md` 核准，切忌沿用 2013 原型的 `kind==3` 硬编码。

---

### 样本 `FLT-04`：真实历史运营客户端断线重连进入玛雅黄金城基线（2022-03-07）
- **来源分类**：`319_baseline` 历史运营真实日志（**原版已验证**，高可信度）
- **日志文件**：`artifacts/myhero_319_baseline/exe_220307155609230.log`（SHA-256：`b9e7746b3fbc178a6a26b2749ccbcb6d3d5a583224e0068546e667b238c5fe91`）
- **关键日志原文摘录**：
  ```text
  L43:    15:56:13: SceneServer加载场景:square.osm
  L5273:  16:12:15: SceneServer加载场景:huangjincheng.osm
  L18914: 16:33:44: connectError:连接错误,Error:10060
  L18918: 16:33:46: Client::ReConnect
  L18937: 16:33:52: SceneServer清理场景
  L18938: 16:33:52: GatewayLoginError:1
  L18939: 16:33:57: Client::ReConnect
  L18973: 16:33:57: 11111111 command::room::S2C_LoadRoomCommand Reverse:0
  L18974: 16:33:58: 11111111 command::room::S2C_LoadRoomCommand Reverse:1
  L19018: 16:33:59: SceneServer加载场景:huangjincheng.osm
  L19019: 16:33:59: 处理完S2C_LoadRoomCommand,发送C2S_LoadRoomCompleteCommand,告诉服务器加载完成
  ```
- **基线意义**：实证原版 3.19 具备完整的**战斗中掉线自动重连回原战局**能力（见 `EV-0041` 与 `02/14` + `0e/39..3a` 被动链路）：
  - 断线后客户端自动尝试 `Client::ReConnect`；
  - 即使首次遇到 `GatewayLoginError:1`（原连接会话尚未清理或 token 竞态），5 秒后二次重连仍可由服务端直接下发 `S2C_LoadRoomCommand`（`Reverse:0/1`）拉回进行中的 `huangjincheng.osm`，客户端自动回发 `C2S_LoadRoomCompleteCommand`。
- **后续复现/回归门禁**：P4 阶段必须用真实 3.19 客户端在战斗中强断 TCP（或拔网线/防火墙阻断 10 秒）后恢复，核验客户端能完整复现上述日志链并回到原房间与原阵营，而非卡死在登录界面或踢回广场。

---

## 3. 分阶段客观通过门禁（Phase Pass Criteria）

以下门禁全部以**真实 3.19 客户端日志 + 服务端抓包/结构化日志 + 客户端视觉结果**为唯一判定依据：

| 阶段 | 测试动作 | 客观通过标准（全部满足才算 PASS） | 明确的不合格信号（任一即 FAIL） |
|---|---|---|---|
| **G1 启动与登录** | 启动 3.19 客户端登录测试账号 | LoginServer 收到 `01/02` 并下发 3.19 格式 `01/03`（`+68 accountName`）；GameServer 接受 31B 截断密码；无 `GatewayLoginError` | 客户端弹「连接错误/验证失败」、反复重连、或仅靠自定义 Python 脚本通过 |
| **G2 进广场/大厅** | 登录完成进入主界面 | 客户端日志出现 `SceneServer加载场景:square.osm`；收到 `02/0d`、`04/14`（14B）及初始背包/角色/VIP/邮件红点同步；广场可移动 | 停留在黑屏/加载条、广场人物卡在原点不能走、`unmapped_319` 出现核心同步包 |
| **G3 商城/背包/社交** | 打开商城购买 1 件虚拟币道具、穿戴套装、加好友/发聊天 | 币种/价格与 `ShopItemBase` 精确一致；扣款成功且余额实时刷新；背包新增物品；**小退重登后余额、道具与穿戴均保留** | 扣款不发货、重登回档、UI 报错、或出现真实人民币充值入口 |
| **G4 开房与进图** | 建玛雅黄金城（ID 3）房、双客户端进房切阵营并点开始 | 房主 `0e/11` 切图生效、`0e/06` 状态按 `1/3/4` 正确流转；点 `0e/17` 后双方日志均出现 `SceneServer加载场景:huangjincheng.osm` 并回发 `04/1a` | 房主按开始无响应、双端阵营不一致、ID 3 与 ID 503 混淆、或仅单人进图 |
| **G5 战斗与交互** | 双端移动/跳跃/施法/举盾/抱公主/结算 | 双方可见平滑 `04/04`/`04/2d` 移动；18B `08/01` 命中扣血且无错位；战士 `08/29..2c` 举盾生效；公主可按 E 抱起并带减速；局终收到 `0e/3b` 结算面板并正确退回房间 | 仅一端能看到位移、技能包长度错位导致断流、公主抱起被拒、或结算后卡死无法返回大厅 |
| **G6 断线重连** | 战斗中强断一端 TCP 5～10 秒后恢复 | 复现 `FLT-04` 日志顺序，服务端识别原战局并重新下发房间/场景加载，重连后血量/阵营/职业一致 | 重连死循环、原连接僵尸残留双角色、或直接强制清零战绩踢回登录页 |

---

## 4. 统一故障排查规程（「最后一个一致步骤 → 第一处差异」）

任何人在后续重构中遇到客户端报错、卡死、无反应或表现异常时，**禁止盲猜改代码**，必须严格按以下 4 步定界：

```text
Step 1 [锁定版本与环境]
  核对客户端目录 SHA-256（第 1 节）与服务端日志时间戳；确认没有混入 2013 资产或旧缓存。

Step 2 [对齐时间轴，定位「最后一个一致步骤」]
  并排对照：
    (a) 客户端日志（exe_*.log）
    (b) 服务端收发帧日志（tx_frame / rx_frame / unmapped_319）
    (c) 04_chains_and_evidence/04_sample_chains.md 或 04_all_chains_catalog.md 中的原版预期链路
  标出最后一个“客户端预期、服务端实收、协议规格三方完全一致”的节点。

Step 3 [定位「第一处差异」并归入三类根因之一]
  - 类型 A（链路未到达）：服务端未收到预期 C2S（检查前端按钮门槛/状态位/红点触发），或收到后无 handler（unmapped_319）。
  - 类型 B（字段理解有误）：收发包已到达，但字节长度、字段偏移、坐标定点数编码（EV-0035）、枚举值（如 0e/06 1/3/4 vs 1/2/3）或 Protobuf schema 与 EngineCore.dll 不符。
    -> 动作：回查 myhero_319_protocol_spec.json、myhero_319_protos/*.proto 与 03_data_and_code/ 索引。
  - 类型 C（缺少原版数据）：客户端行为依赖 UNOB-01..08（如服务端地图布点表 SavePrincessConfigTable.xml、服务端公式/掉率）。
    -> 动作：先在 gaps_and_unknowns.csv 登记或核对 GAP 编号；若必须落地替代方案，代码注释与文档必须显式标为「[重构版自定]」，严禁冒充「原版已验证」。

Step 4 [最小修复 + 同链路回归]
  修复后不仅验证当前 Bug 消失，还必须重跑该链路上下游至少 1 次完整闭环（含小退重登持久化检查），防止修一处坏两处。
```

---

## 5. 回归检查单模板（每次修复必须留档）

```markdown
### 回归记录：[日期]-[问题编号/GAP编号]
- **测试客户端**：`319_baseline` 副本（核验 `EngineCore.dll` SHA-256 = `14214857...`）
- **测试形态**：[ ] 单真实客户端  [ ] 双真实客户端联机  （注：自动化脚本测试仅作前置单测，不计入真机通过）
- **最后一个一致步骤**：<opcode / 日志行号>
- **第一处差异与根因类型**：[ ] A 链路未到达  [ ] B 字段理解有误  [ ] C 缺少原版数据（已标 [重构版自定]）
- **修改范围**：<文件与函数>
- **同链路回归结果**：
  - [ ] 本次故障步骤通过
  - [ ] 上游入口（登录/进大厅/建房）未退化
  - [ ] 下游结果（状态刷新/结算/小退重登持久化）未退化
  - [ ] 服务端日志无新增 `unmapped_319` 或未捕获异常
```
